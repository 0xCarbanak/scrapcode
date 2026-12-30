use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "debug-types", derive(Debug))]
pub struct MalleableProfile {
    #[serde(rename = "n")]
    pub name: String,

    #[serde(rename = "u")]
    pub beacon_uri: String,

    #[serde(rename = "m")]
    pub method: String,

    #[serde(rename = "h")]
    pub headers: HashMap<String, String>,

    #[serde(rename = "ct")]
    pub content_type: String,

    #[serde(rename = "rt")]
    pub response_content_type: String,

    #[serde(rename = "hh", skip_serializing_if = "Option::is_none")]
    pub host_header: Option<String>,
}

impl Default for MalleableProfile {
    fn default() -> Self {
        Self {
            name: "default".into(),
            beacon_uri: "/api/v1/health".into(),
            method: "POST".into(),
            headers: HashMap::new(),
            content_type: "application/json".into(),
            response_content_type: "application/json".into(),
            host_header: None,
        }
    }
}

impl MalleableProfile {
    pub fn azure_cdn() -> Self {
        let mut headers = HashMap::new();
        headers.insert("X-Azure-Ref".into(), "0".into());
        headers.insert("X-Cache".into(), "CONFIG_NOCACHE".into());

        Self {
            name: "azure-cdn".into(),
            beacon_uri: "/cdn/v1/content/update".into(),
            method: "POST".into(),
            headers,
            content_type: "application/octet-stream".into(),
            response_content_type: "application/octet-stream".into(),
            host_header: None,
        }
    }

    pub fn aws_health() -> Self {
        let mut headers = HashMap::new();
        headers.insert("X-Amz-Request-Id".into(), "placeholder".into());

        Self {
            name: "aws-health".into(),
            beacon_uri: "/ping".into(),
            method: "POST".into(),
            headers,
            content_type: "application/x-amz-json-1.1".into(),
            response_content_type: "application/x-amz-json-1.1".into(),
            host_header: None,
        }
    }

    pub fn ms_graph() -> Self {
        let mut headers = HashMap::new();
        headers.insert("Authorization".into(), "Bearer eyJ0eXAi...".into());
        headers.insert("ConsistencyLevel".into(), "eventual".into());

        Self {
            name: "ms-graph".into(),
            beacon_uri: "/v1.0/me/drive/root/delta".into(),
            method: "POST".into(),
            headers,
            content_type: "application/json".into(),
            response_content_type: "application/json; odata.metadata=minimal".into(),
            host_header: Some("graph.microsoft.com".into()),
        }
    }

    pub fn slack_api() -> Self {
        let mut headers = HashMap::new();
        headers.insert("X-Slack-Req-Id".into(), "placeholder".into());

        Self {
            name: "slack-api".into(),
            beacon_uri: "/api/conversations.history".into(),
            method: "POST".into(),
            headers,
            content_type: "application/x-www-form-urlencoded".into(),
            response_content_type: "application/json; charset=utf-8".into(),
            host_header: Some("slack.com".into()),
        }
    }

    pub fn from_file(path: &str) -> Result<Self, String> {
        let data = std::fs::read_to_string(path)
            .map_err(|e| format!("{e}"))?;
        serde_json::from_str(&data)
            .map_err(|e| format!("{e}"))
    }

    pub fn by_name(name: &str) -> Option<Self> {
        match name.to_lowercase().as_str() {
            "default" => Some(Self::default()),
            "azure-cdn" | "azure" => Some(Self::azure_cdn()),
            "aws-health" | "aws" => Some(Self::aws_health()),
            "ms-graph" | "graph" => Some(Self::ms_graph()),
            "slack-api" | "slack" => Some(Self::slack_api()),
            _ => None,
        }
    }

    pub fn list_profiles() -> Vec<&'static str> {
        vec!["default", "azure-cdn", "aws-health", "ms-graph", "slack-api"]
    }
}
