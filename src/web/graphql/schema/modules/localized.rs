use async_graphql::{Context, InputObject, Object, Result};
use identity_application::error::codes::rbac;
use identity_domain::authorization::{LocalizedMetadata, LocalizedText};

use crate::graphql::schema::error::app_error;

#[derive(Clone, InputObject)]
pub(crate) struct LocalizedTextInput {
    #[graphql(validator(chars_min_length = 1, chars_max_length = 35))]
    pub locale: String,
    #[graphql(validator(chars_max_length = 1024))]
    pub value: String,
}

impl From<LocalizedTextInput> for LocalizedText {
    fn from(input: LocalizedTextInput) -> Self {
        Self {
            locale: input.locale,
            value: input.value,
        }
    }
}

pub(crate) struct LocalizedTextNode {
    locale: String,
    value: String,
}

impl From<LocalizedText> for LocalizedTextNode {
    fn from(value: LocalizedText) -> Self {
        Self {
            locale: value.locale,
            value: value.value,
        }
    }
}

#[Object(name = "LocalizedText")]
impl LocalizedTextNode {
    async fn locale(&self) -> &str {
        &self.locale
    }

    async fn value(&self) -> &str {
        &self.value
    }
}

/// Optional translations. There is no default locale and the client chooses which
/// translation to present.
#[derive(Clone, InputObject)]
pub(crate) struct LocalizedMetadataInput {
    #[graphql(default, validator(max_items = 20))]
    pub names: Vec<LocalizedTextInput>,
    #[graphql(default, validator(max_items = 20))]
    pub descriptions: Vec<LocalizedTextInput>,
}

impl LocalizedMetadataInput {
    pub(crate) fn into_domain(self, ctx: &Context<'_>) -> Result<LocalizedMetadata> {
        LocalizedMetadata::canonicalize(from_inputs(self.names), from_inputs(self.descriptions))
            .map_err(|_| app_error(ctx, rbac::error::InvalidLocalizedMetadata::new()))
    }
}

pub(crate) fn nodes(entries: &[LocalizedText]) -> Vec<LocalizedTextNode> {
    entries.iter().cloned().map(Into::into).collect()
}

pub(crate) fn from_inputs(entries: Vec<LocalizedTextInput>) -> Vec<LocalizedText> {
    entries.into_iter().map(Into::into).collect()
}

pub(crate) fn names(metadata: &LocalizedMetadata) -> Vec<LocalizedTextNode> {
    nodes(&metadata.names)
}

pub(crate) fn descriptions(metadata: &LocalizedMetadata) -> Vec<LocalizedTextNode> {
    nodes(&metadata.descriptions)
}
