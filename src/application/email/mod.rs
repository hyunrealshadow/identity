//! Outgoing email: how the instance delivers messages and the templates an
//! operator may localize for each kind of message.

pub mod compose;
pub mod delivery;
pub mod link;
pub mod management;
pub mod settings;
pub mod template;

pub use compose::{EmailRecipient, render_templated_email};
pub use delivery::{
    EmailDelivery, EmailDeliveryError, EmailDeliverySource, EmailMessage, EmailSender,
    hold_email_delivery_secrets, open_email_delivery,
};
pub use identity_domain::email::OutboundEmail;
pub use link::{
    LinkToken, link_digest, link_matches, login_link_prefix, login_page_url, plausible_link_token,
};
pub use template::{
    EmailTemplate, EmailTemplateContent, EmailTemplateKind, EmailTemplatePart,
    EmailTemplatePreviewScenario, EmailTemplateRenderError, EmailTemplateRenderer, EmailTemplates,
    RenderedEmail, built_in_template, effective_template,
};
