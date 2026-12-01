//! Document cost limits enforced before any resolver runs.
//!
//! The limits are checked here instead of through async-graphql's built-in
//! `limit_depth`/`limit_complexity`, whose rejections are untyped English
//! messages. Every rejection is a catalog error with its configured maximum.

use std::sync::Arc;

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
        if alias_count_exceeds(&document, self.max_aliases) {
            return Err(rejection(
                ctx,
                graphql_transport::error::QueryTooComplex::new(self.max_complexity).into(),
            ));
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

fn alias_count_exceeds(document: &ExecutableDocument, max_aliases: usize) -> bool {
    let mut aliases = 0usize;
    let mut visiting = Vec::new();
    for (_, operation) in document.operations.iter() {
        if selection_set_alias_count_exceeds(
            document,
            &operation.node.selection_set.node,
            max_aliases,
            &mut aliases,
            &mut visiting,
        ) {
            return true;
        }
    }
    false
}

fn selection_set_alias_count_exceeds<'a>(
    document: &'a ExecutableDocument,
    selection_set: &'a SelectionSet,
    max_aliases: usize,
    aliases: &mut usize,
    visiting: &mut Vec<&'a str>,
) -> bool {
    for selection in &selection_set.items {
        match &selection.node {
            Selection::Field(field) => {
                *aliases += usize::from(field.node.alias.is_some());
                if *aliases > max_aliases {
                    return true;
                }
                if selection_set_alias_count_exceeds(
                    document,
                    &field.node.selection_set.node,
                    max_aliases,
                    aliases,
                    visiting,
                ) {
                    return true;
                }
            }
            Selection::InlineFragment(fragment) => {
                if selection_set_alias_count_exceeds(
                    document,
                    &fragment.node.selection_set.node,
                    max_aliases,
                    aliases,
                    visiting,
                ) {
                    return true;
                }
            }
            Selection::FragmentSpread(spread) => {
                let name = spread.node.fragment_name.node.as_str();
                if visiting.contains(&name) {
                    continue;
                }
                if let Some(fragment) = document.fragments.get(name) {
                    visiting.push(name);
                    let exceeded = selection_set_alias_count_exceeds(
                        document,
                        &fragment.node.selection_set.node,
                        max_aliases,
                        aliases,
                        visiting,
                    );
                    visiting.pop();
                    if exceeded {
                        return true;
                    }
                }
            }
        }
    }
    false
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

    use super::alias_count_exceeds;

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
        assert!(alias_count_exceeds(&doc, 109));
        assert!(!alias_count_exceeds(&doc, 110));

        let cyclic = parse_query(
            "query { ...A } fragment A on Query { x: id ...B } fragment B on Query { y: id ...A }",
        )
        .unwrap();
        assert!(!alias_count_exceeds(&cyclic, 10));
        assert!(alias_count_exceeds(&cyclic, 1));
    }
}
