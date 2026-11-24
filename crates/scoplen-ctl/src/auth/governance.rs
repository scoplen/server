// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only preflight of the delegated application credential and selected Auth Space.

use std::{
    collections::HashSet,
    io::{self, IsTerminal as _, Read as _},
    path::Path,
};

use scoplen_control::governance::{
    GovernanceClient, GovernanceError, MAX_GOVERNED_HOSTS, valid_auth_identifier, validate_origin,
};
use uuid::{Uuid, Variant};
use zeroize::Zeroizing;

use crate::diagnostic_http::diagnostic_client;

const INPUT_LIMIT: usize = 1_024;

pub(super) async fn check(
    origin: &str,
    client_id: &str,
    space_id: &str,
    probe_hosts: &[String],
    ca: Option<&Path>,
) -> Result<String, &'static str> {
    validate_origin(origin)?;
    let hosts = reviewed_hosts(probe_hosts)?;
    let (credential, subject) = read_input(!hosts.is_empty())?;
    let client = GovernanceClient::new(diagnostic_client(ca)?, origin, &credential)?;
    let verified = client.verify(client_id, space_id).await.map_err(GovernanceError::message)?;
    let mut report = serde_json::to_value(verified.binding())
        .map_err(|_| "could not encode the reviewed installation.")?;
    if !hosts.is_empty() {
        let decisions =
            verified.check_hosts(&subject, &hosts).await.map_err(GovernanceError::message)?;
        if let [decision] = decisions.as_slice() {
            report["decision_id"] = serde_json::json!(decision.decision_id);
        } else {
            report["decisions"] = serde_json::json!(decisions);
        }
    }
    Ok(format!("{report:#}"))
}

fn reviewed_hosts(inputs: &[String]) -> Result<Vec<Uuid>, &'static str> {
    const INVALID: &str =
        "provide up to 100 distinct reviewed Host IDs as canonical lowercase UUIDv7 values.";
    if inputs.len() > MAX_GOVERNED_HOSTS {
        return Err(INVALID);
    }
    let mut seen = HashSet::new();
    inputs
        .iter()
        .map(|value| {
            let id = Uuid::parse_str(value).map_err(|_| INVALID)?;
            if id.get_version_num() != 7
                || id.get_variant() != Variant::RFC4122
                || id.to_string() != *value
                || !seen.insert(id)
            {
                return Err(INVALID);
            }
            Ok(id)
        })
        .collect()
}

fn read_input(probe: bool) -> Result<(Zeroizing<String>, Zeroizing<String>), &'static str> {
    let invalid = if probe {
        "pipe the dedicated application API key and verified human account ID on separate input lines."
    } else {
        "pipe one dedicated application API key to standard input."
    };
    let input = io::stdin();
    if input.is_terminal() {
        return Err(invalid);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    input.take((INPUT_LIMIT + 1) as u64).read_to_end(&mut bytes).map_err(|_| invalid)?;
    if bytes.len() > INPUT_LIMIT {
        return Err(invalid);
    }
    let input = std::str::from_utf8(&bytes).map_err(|_| invalid)?;
    let (key, subject) = if probe {
        let mut lines = input.lines();
        let key = lines.next().ok_or(invalid)?;
        let subject =
            lines.next().filter(|line| valid_auth_identifier(line, "usr_")).ok_or(invalid)?;
        if lines.next().is_some() {
            return Err(invalid);
        }
        (key, subject)
    } else {
        (input.trim_ascii(), "")
    };
    Ok((Zeroizing::new(key.to_owned()), Zeroizing::new(subject.to_owned())))
}
