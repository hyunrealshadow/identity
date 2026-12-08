use identity_domain::authorization::ScopeDescription;

pub(crate) struct TestScopeCatalog(pub Vec<String>);

impl TestScopeCatalog {
    pub(crate) fn list_names(&self) -> Vec<String> {
        self.0.clone()
    }

    pub(crate) fn find_by_names(&self, names: &[&str]) -> Vec<ScopeDescription> {
        self.0
            .iter()
            .filter(|name| names.contains(&name.as_str()))
            .map(|name| ScopeDescription {
                code: name.clone(),
                name: name.clone(),
                names: Default::default(),
                description: name.clone(),
                descriptions: Default::default(),
            })
            .collect()
    }
}
