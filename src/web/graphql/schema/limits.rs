//! Document cost limits enforced before any resolver runs.
//!
//! The limits are checked here instead of through async-graphql's built-in
//! `limit_depth`/`limit_complexity`, whose rejections are untyped English
//! messages. Every rejection is a catalog error with its configured maximum.

use std::{collections::HashMap, sync::Arc};

use async_graphql::{
    ServerError, ServerResult, ValidationResult, Variables,
    extensions::{Extension, ExtensionContext, ExtensionFactory, NextParseQuery, NextValidation},
    parser::types::{ExecutableDocument, Selection, SelectionSet},
};
use identity_application::error::{AppError, codes::graphql_transport};
use unic_langid::langid;

use super::{context::RequestContext, error::project};
use crate::infrastructure::i18n::I18n;

#[derive(Debug, Clone, Copy)]
pub(crate) struct QueryLimits {
    pub max_depth: usize,
    pub max_complexity: usize,
    /// Aliases must remain bounded even for fields projected from an
    /// already-loaded row, so they share the complexity budget.
    pub max_aliases: usize,
}

impl ExtensionFactory for QueryLimits {
    fn create(&self) -> Arc<dyn Extension> {
        Arc::new(*self)
    }
}

#[async_trait::async_trait]
impl Extension for QueryLimits {
    async fn parse_query(
        &self,
        ctx: &ExtensionContext<'_>,
        query: &str,
        variables: &Variables,
        next: NextParseQuery<'_>,
    ) -> ServerResult<ExecutableDocument> {
        let document = next.run(ctx, query, variables).await?;
        if let Err(violation) = check_document_limits(&document, *self) {
            let error: AppError = match violation {
                DocumentLimitViolation::TooDeep => {
                    graphql_transport::error::QueryTooDeep::new(self.max_depth).into()
                }
                DocumentLimitViolation::TooComplex => {
                    graphql_transport::error::QueryTooComplex::new(self.max_complexity).into()
                }
            };
            return Err(rejection(ctx, error));
        }
        Ok(document)
    }

    async fn validation(
        &self,
        ctx: &ExtensionContext<'_>,
        next: NextValidation<'_>,
    ) -> Result<ValidationResult, Vec<ServerError>> {
        let result = next.run(ctx).await?;
        if result.depth > self.max_depth {
            return Err(vec![rejection(
                ctx,
                graphql_transport::error::QueryTooDeep::new(self.max_depth).into(),
            )]);
        }
        if result.complexity > self.max_complexity {
            return Err(vec![rejection(
                ctx,
                graphql_transport::error::QueryTooComplex::new(self.max_complexity).into(),
            )]);
        }
        Ok(result)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DocumentLimitViolation {
    TooDeep,
    TooComplex,
}

#[derive(Debug, Clone, Copy, Default)]
struct SelectionCost {
    aliases: usize,
    selections: usize,
}

impl SelectionCost {
    fn saturating_add(self, other: Self) -> Self {
        Self {
            aliases: self.aliases.saturating_add(other.aliases),
            selections: self.selections.saturating_add(other.selections),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum FragmentState {
    Visiting,
    Computed(SelectionCost),
}

#[derive(Debug, Clone, Copy)]
struct DocumentBudget {
    max_aliases: usize,
    max_expanded_selections: usize,
    max_recursion_depth: usize,
    max_traversal_steps: usize,
}

impl DocumentBudget {
    fn from_limits(limits: QueryLimits) -> Self {
        let max_expanded_selections = limits
            .max_complexity
            .max(limits.max_aliases)
            .saturating_mul(16)
            .max(4_096);
        Self {
            max_aliases: limits.max_aliases,
            max_expanded_selections,
            max_recursion_depth: limits.max_depth.saturating_mul(4).max(64),
            max_traversal_steps: max_expanded_selections,
        }
    }
}

struct DocumentMeasure<'a> {
    document: &'a ExecutableDocument,
    budget: DocumentBudget,
    fragments: HashMap<&'a str, FragmentState>,
    visited_steps: usize,
}

impl<'a> DocumentMeasure<'a> {
    fn new(document: &'a ExecutableDocument, budget: DocumentBudget) -> Self {
        Self {
            document,
            budget,
            fragments: HashMap::new(),
            visited_steps: 0,
        }
    }

    fn exceeds_cost(&self, cost: SelectionCost) -> bool {
        cost.aliases > self.budget.max_aliases
            || cost.selections > self.budget.max_expanded_selections
    }

    fn measure_selection_set(
        &mut self,
        selection_set: &'a SelectionSet,
        recursion_depth: usize,
    ) -> Result<(SelectionCost, bool), DocumentLimitViolation> {
        if recursion_depth > self.budget.max_recursion_depth {
            return Err(DocumentLimitViolation::TooDeep);
        }

        let mut total = SelectionCost::default();
        let mut saw_cycle = false;

        for selection in &selection_set.items {
            self.visited_steps = self.visited_steps.saturating_add(1);
            if self.visited_steps > self.budget.max_traversal_steps {
                return Err(DocumentLimitViolation::TooComplex);
            }

            total.selections = total.selections.saturating_add(1);

            match &selection.node {
                Selection::Field(field) => {
                    total.aliases = total
                        .aliases
                        .saturating_add(usize::from(field.node.alias.is_some()));
                    if self.exceeds_cost(total) {
                        return Err(DocumentLimitViolation::TooComplex);
                    }
                    if !field.node.selection_set.node.items.is_empty() {
                        let (nested, nested_cycle) = self.measure_selection_set(
                            &field.node.selection_set.node,
                            recursion_depth + 1,
                        )?;
                        total = total.saturating_add(nested);
                        saw_cycle |= nested_cycle;
                    }
                }
                Selection::InlineFragment(fragment) => {
                    let (nested, nested_cycle) = self.measure_selection_set(
                        &fragment.node.selection_set.node,
                        recursion_depth + 1,
                    )?;
                    total = total.saturating_add(nested);
                    saw_cycle |= nested_cycle;
                }
                Selection::FragmentSpread(spread) => {
                    let (nested, nested_cycle) = self.measure_fragment(
                        spread.node.fragment_name.node.as_str(),
                        recursion_depth + 1,
                    )?;
                    total = total.saturating_add(nested);
                    saw_cycle |= nested_cycle;
                }
            }

            if self.exceeds_cost(total) {
                return Err(DocumentLimitViolation::TooComplex);
            }
        }

        Ok((total, saw_cycle))
    }

    fn measure_fragment(
        &mut self,
        name: &'a str,
        recursion_depth: usize,
    ) -> Result<(SelectionCost, bool), DocumentLimitViolation> {
        if recursion_depth > self.budget.max_recursion_depth {
            return Err(DocumentLimitViolation::TooDeep);
        }

        match self.fragments.get(name).copied() {
            Some(FragmentState::Computed(cost)) => return Ok((cost, false)),
            Some(FragmentState::Visiting) => return Ok((SelectionCost::default(), true)),
            None => {}
        }

        let Some(fragment) = self.document.fragments.get(name) else {
            return Ok((SelectionCost::default(), false));
        };

        self.fragments.insert(name, FragmentState::Visiting);
        let outcome =
            self.measure_selection_set(&fragment.node.selection_set.node, recursion_depth);
        match outcome {
            Ok((cost, saw_cycle)) => {
                if saw_cycle {
                    // Do not cache cycle-truncated results; sibling spreads could
                    // otherwise observe an incomplete count.
                    self.fragments.remove(name);
                } else {
                    self.fragments.insert(name, FragmentState::Computed(cost));
                }
                Ok((cost, saw_cycle))
            }
            Err(err) => {
                self.fragments.remove(name);
                Err(err)
            }
        }
    }
}

fn check_document_limits(
    document: &ExecutableDocument,
    limits: QueryLimits,
) -> Result<(), DocumentLimitViolation> {
    let budget = DocumentBudget::from_limits(limits);
    let mut measure = DocumentMeasure::new(document, budget);
    let mut total = SelectionCost::default();

    for (_, operation) in document.operations.iter() {
        let (cost, _) = measure.measure_selection_set(&operation.node.selection_set.node, 0)?;
        total = total.saturating_add(cost);
        if measure.exceeds_cost(total) {
            return Err(DocumentLimitViolation::TooComplex);
        }
    }

    Ok(())
}

fn rejection(ctx: &ExtensionContext<'_>, error: AppError) -> ServerError {
    let projected = match ctx.data_opt::<RequestContext>() {
        Some(request) => project(request.state.resources().i18n(), &request.locale, &error),
        None => {
            let i18n = I18n::disabled();
            project(&i18n, &langid!("en-US"), &error)
        }
    };
    ServerError {
        message: projected.message,
        source: projected.source,
        locations: Vec::new(),
        path: Vec::new(),
        extensions: projected.extensions,
    }
}

#[cfg(test)]
mod tests {
    use async_graphql::parser::parse_query;

    use super::{DocumentLimitViolation, QueryLimits, check_document_limits};

    fn limits(max_depth: usize, max_complexity: usize, max_aliases: usize) -> QueryLimits {
        QueryLimits {
            max_depth,
            max_complexity,
            max_aliases,
        }
    }

    #[test]
    fn alias_limit_counts_expanded_fragment_spreads_and_handles_cycles() {
        let mut spreads = String::new();
        for i in 0..10 {
            spreads.push_str(&format!("a{i}: actor {{ ...F }} "));
        }
        let mut frag_fields = String::new();
        for j in 0..10 {
            frag_fields.push_str(&format!("l{j}: label "));
        }
        let doc = parse_query(format!(
            "query {{ {spreads} }} fragment F on AuditActor {{ {frag_fields} }}"
        ))
        .unwrap();

        // 10 outer aliases + 10 * 10 fragment aliases = 110 expanded aliases (raw AST only has 20).
        assert_eq!(
            check_document_limits(&doc, limits(15, 3000, 109)),
            Err(DocumentLimitViolation::TooComplex)
        );
        assert_eq!(check_document_limits(&doc, limits(15, 3000, 110)), Ok(()));

        let cyclic = parse_query(
            "query { ...A } fragment A on Query { x: id ...B } fragment B on Query { y: id ...A }",
        )
        .unwrap();
        assert_eq!(check_document_limits(&cyclic, limits(15, 3000, 10)), Ok(()));
        assert_eq!(
            check_document_limits(&cyclic, limits(15, 3000, 1)),
            Err(DocumentLimitViolation::TooComplex)
        );
    }

    #[test]
    fn zero_alias_fragment_dag_is_rejected_without_exponential_traversal() {
        let mut fragments = String::new();
        for i in 0..40 {
            let next = i + 1;
            fragments.push_str(&format!(
                "fragment F{i} on Query {{ ...F{next} ...F{next} }} "
            ));
        }
        let doc = parse_query(format!(
            "query {{ ...F0 }} {fragments} fragment F40 on Query {{ id }}"
        ))
        .unwrap();

        assert_eq!(
            check_document_limits(&doc, limits(15, 3000, 3000)),
            Err(DocumentLimitViolation::TooComplex)
        );
    }

    #[test]
    fn cyclic_fragment_dag_is_bounded_by_traversal_budget() {
        let mut fragments = String::new();
        for i in 0..39 {
            let next = i + 1;
            fragments.push_str(&format!(
                "fragment F{i} on Query {{ ...F{next} ...F{next} }} "
            ));
        }
        let doc = parse_query(format!(
            "query {{ ...F0 }} {fragments} fragment F39 on Query {{ ...C ...C }} fragment C on Query {{ ...C }}"
        ))
        .unwrap();

        assert_eq!(
            check_document_limits(&doc, limits(15, 3000, 3000)),
            Err(DocumentLimitViolation::TooComplex)
        );
    }

    #[test]
    fn deeply_nested_inline_fragments_hit_recursion_limit() {
        let mut query = "query ".to_owned();
        for _ in 0..40 {
            query.push_str("{ ... on Query ");
        }
        query.push_str("{ ...F0 }");
        for _ in 0..40 {
            query.push_str(" }");
        }
        let mut fragments = String::new();
        for i in 0..40 {
            let next = i + 1;
            fragments.push_str(&format!("fragment F{i} on Query {{ ...F{next} }} "));
        }
        let doc = parse_query(format!(
            "{query} {fragments} fragment F40 on Query {{ id }}"
        ))
        .unwrap();

        assert_eq!(
            check_document_limits(&doc, limits(15, 3000, 3000)),
            Err(DocumentLimitViolation::TooDeep)
        );
    }

    #[test]
    fn deep_linear_fragment_chain_hits_recursion_limit() {
        let mut fragments = String::new();
        for i in 0..100 {
            let next = i + 1;
            fragments.push_str(&format!("fragment F{i} on Query {{ ...F{next} }} "));
        }
        let doc = parse_query(format!(
            "query {{ ...F0 }} {fragments} fragment F100 on Query {{ id }}"
        ))
        .unwrap();

        assert_eq!(
            check_document_limits(&doc, limits(15, 3000, 3000)),
            Err(DocumentLimitViolation::TooDeep)
        );
    }
}
