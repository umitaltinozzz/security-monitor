use crate::purl::PackageEcosystem;
use cargo_lock::Lockfile as CargoLockfile;
use pep508_rs::{Requirement, VerbatimUrl, VersionOrUrl};
use serde_json::Value as JsonValue;
use serde_yaml_ng::Value as YamlValue;
use std::collections::{HashMap, HashSet, VecDeque};
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedPackage {
    pub(crate) ecosystem: PackageEcosystem,
    pub(crate) name: String,
    pub(crate) version: Option<String>,
    pub(crate) source_type: &'static str,
    pub(crate) dependency_scope: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParseFailure;

pub(crate) fn parse_lockfile(
    filename: &str,
    contents: &str,
) -> Result<(Vec<ParsedPackage>, bool), ParseFailure> {
    if filename == "bun.lock" {
        return parse_bun_lock(contents);
    }
    match filename {
        "package-lock.json" => parse_package_lock(contents),
        "pnpm-lock.yaml" => parse_pnpm_lock(contents),
        "yarn.lock" => parse_yarn_lock(contents),
        "poetry.lock" => parse_poetry_lock(contents),
        "uv.lock" => parse_uv_lock(contents),
        "Pipfile.lock" => parse_pipfile_lock(contents),
        "composer.lock" => parse_composer_lock(contents),
        "go.sum" => parse_go_sum(contents),
        "go.mod" => parse_go_mod(contents),
        "Cargo.lock" => parse_cargo_lock(contents),
        _ => Err(ParseFailure),
    }
    .map(|packages| (packages, false))
}

pub(crate) fn parse_requirement_line(line: &str) -> Result<Option<ParsedPackage>, ParseFailure> {
    let line = strip_requirement_comment(line).trim();
    if line.is_empty() || line.starts_with('-') {
        return Ok(None);
    }
    let line = strip_hash_options(line);
    if line.is_empty() {
        return Ok(None);
    }
    let requirement = Requirement::<VerbatimUrl>::from_str(line).map_err(|_| ParseFailure)?;
    let version = requirement
        .version_or_url
        .as_ref()
        .and_then(|specifier| match specifier {
            VersionOrUrl::VersionSpecifier(specifiers) => {
                exact_python_version(&specifiers.to_string())
            }
            VersionOrUrl::Url(_) => None,
        });
    Ok(Some(ParsedPackage {
        ecosystem: PackageEcosystem::Pypi,
        name: requirement.name.to_string(),
        version,
        source_type: "manifest",
        dependency_scope: "unknown",
    }))
}

pub(crate) fn parse_editable_requirement(line: &str) -> Option<ParsedPackage> {
    let line = line.trim();
    let value = line
        .strip_prefix("--editable")
        .or_else(|| line.strip_prefix("-e"))?
        .trim_start_matches(['=', ' ']);
    let egg = value.split_once("#egg=")?.1;
    let name = egg.split(['&', '#']).next()?.trim();
    (!name.is_empty()).then(|| ParsedPackage {
        ecosystem: PackageEcosystem::Pypi,
        name: name.to_owned(),
        version: None,
        source_type: "manifest",
        dependency_scope: "unknown",
    })
}

pub(crate) fn requirement_include(line: &str) -> Option<(&str, bool)> {
    let line = strip_requirement_comment(line).trim();
    for (prefix, is_constraint) in [
        ("-r", false),
        ("--requirement", false),
        ("-c", true),
        ("--constraint", true),
    ] {
        if let Some(value) = line.strip_prefix(prefix)
            && (value.is_empty() || value.chars().next().is_some_and(char::is_whitespace))
            && !value.trim().is_empty()
        {
            return Some((value.trim(), is_constraint));
        }
    }
    None
}

pub(crate) fn requirement_is_ignored_option(line: &str) -> bool {
    let trimmed = strip_requirement_comment(line).trim();
    trimmed.is_empty()
        || [
            "--index-url",
            "--extra-index-url",
            "--trusted-host",
            "--find-links",
            "--no-index",
            "--require-hashes",
            "--only-binary",
            "--no-binary",
        ]
        .iter()
        .any(|option| is_option(trimmed, option))
}

fn is_option(value: &str, option: &str) -> bool {
    value == option
        || value
            .strip_prefix(option)
            .is_some_and(|suffix| suffix.starts_with([' ', '=']))
}

fn parse_package_lock(contents: &str) -> Result<Vec<ParsedPackage>, ParseFailure> {
    let value: JsonValue = serde_json::from_str(contents).map_err(|_| ParseFailure)?;
    let root = value.as_object().ok_or(ParseFailure)?;
    let mut packages = Vec::new();
    if let Some(locked) = root.get("packages") {
        let entries = locked.as_object().ok_or(ParseFailure)?;
        for (path, item) in entries {
            if path.is_empty() || item.get("link").and_then(JsonValue::as_bool) == Some(true) {
                continue;
            }
            let Some(name) = item
                .get("name")
                .and_then(JsonValue::as_str)
                .or_else(|| npm_name_from_node_modules_path(path))
            else {
                continue;
            };
            let Some(version) = item.get("version").and_then(JsonValue::as_str) else {
                continue;
            };
            push_package(
                &mut packages,
                PackageEcosystem::Npm,
                name,
                Some(version),
                "lockfile",
            );
            if let Some(package) = packages.last_mut() {
                package.dependency_scope = npm_scope(item);
            }
        }
    } else if let Some(dependencies) = root.get("dependencies") {
        parse_npm_v1_dependencies(dependencies, &mut packages, "unknown")?;
    } else {
        return Err(ParseFailure);
    }
    Ok(packages)
}

fn parse_npm_v1_dependencies(
    value: &JsonValue,
    packages: &mut Vec<ParsedPackage>,
    inherited_scope: &'static str,
) -> Result<(), ParseFailure> {
    let dependencies = value.as_object().ok_or(ParseFailure)?;
    for (key, dependency) in dependencies {
        let item = dependency.as_object().ok_or(ParseFailure)?;
        let explicit_scope = npm_scope(dependency);
        let scope = if explicit_scope == "unknown" {
            inherited_scope
        } else {
            explicit_scope
        };
        if let Some(version) = item.get("version").and_then(JsonValue::as_str) {
            let name = item.get("name").and_then(JsonValue::as_str).unwrap_or(key);
            push_package(
                packages,
                PackageEcosystem::Npm,
                name,
                Some(version),
                "lockfile",
            );
            if let Some(package) = packages.last_mut() {
                package.dependency_scope = scope;
            }
        }
        if let Some(children) = item.get("dependencies") {
            parse_npm_v1_dependencies(children, packages, scope)?;
        }
    }
    Ok(())
}

fn npm_name_from_node_modules_path(path: &str) -> Option<&str> {
    let suffix = path.rsplit_once("node_modules/")?.1;
    (!suffix.is_empty() && !suffix.contains("/node_modules/")).then_some(suffix)
}

fn npm_scope(item: &JsonValue) -> &'static str {
    match item.get("dev").and_then(JsonValue::as_bool) {
        Some(true) => "development",
        Some(false) => "runtime",
        None => "unknown",
    }
}

fn parse_pnpm_lock(contents: &str) -> Result<Vec<ParsedPackage>, ParseFailure> {
    let value: YamlValue = serde_yaml_ng::from_str(contents).map_err(|_| ParseFailure)?;
    let mapping = value.as_mapping().ok_or(ParseFailure)?;
    let packages_key = YamlValue::String("packages".to_owned());
    let entries = mapping.get(&packages_key).and_then(YamlValue::as_mapping);
    let mut packages = Vec::new();
    if let Some(entries) = entries {
        for (key, item) in entries {
            let Some(locator) = key.as_str() else {
                continue;
            };
            let parsed = parse_pnpm_locator(locator).or_else(|| {
                let name = item.get("name")?.as_str()?;
                let version = item.get("version")?.as_str()?;
                Some((name.to_owned(), version.to_owned()))
            });
            if let Some((name, version)) = parsed {
                push_package(
                    &mut packages,
                    PackageEcosystem::Npm,
                    &name,
                    Some(&version),
                    "lockfile",
                );
                if let Some(package) = packages.last_mut() {
                    package.dependency_scope = item
                        .get("dev")
                        .and_then(YamlValue::as_bool)
                        .map_or("unknown", |dev| if dev { "development" } else { "runtime" });
                }
            }
        }
    } else if mapping.contains_key(YamlValue::String("importers".to_owned())) {
        // Empty importers are valid for a workspace with no external packages.
    } else {
        return Err(ParseFailure);
    }
    Ok(packages)
}

fn parse_pnpm_locator(locator: &str) -> Option<(String, String)> {
    let locator = locator
        .trim_start_matches('/')
        .split('(')
        .next()
        .unwrap_or_default();
    let package_separator = if locator.starts_with('@') {
        locator.find('/').and_then(|slash| {
            locator[slash + 1..]
                .find('@')
                .map(|separator| slash + 1 + separator)
        })
    } else {
        locator.find('@')
    };
    if let Some(package_separator) = package_separator.filter(|separator| *separator > 0) {
        let name = &locator[..package_separator];
        let version = locator[package_separator + 1..]
            .split(['(', '_'])
            .next()
            .unwrap_or_default();
        if !name.is_empty() && !version.is_empty() {
            return Some((name.to_owned(), version.to_owned()));
        }
    }
    if locator.starts_with('@') {
        let mut parts = locator.splitn(3, '/');
        let scope = parts.next()?;
        let package = parts.next()?;
        let version = parts.next()?.split(['(', '_']).next()?;
        if !package.is_empty() && !version.is_empty() {
            return Some((format!("{scope}/{package}"), version.to_owned()));
        }
    } else {
        let (name, version) = locator.split_once('/')?;
        let version = version.split(['(', '_']).next()?;
        if !name.is_empty() && !version.is_empty() {
            return Some((name.to_owned(), version.to_owned()));
        }
    }
    None
}

fn parse_yarn_lock(contents: &str) -> Result<Vec<ParsedPackage>, ParseFailure> {
    let lockfile = yarn_lock_parser::parse_str(contents).map_err(|_| ParseFailure)?;
    Ok(lockfile
        .entries
        .into_iter()
        .filter(|entry| {
            !entry.name.is_empty() && !entry.version.is_empty() && !is_workspace_entry(entry)
        })
        .map(|entry| {
            let name = resolved_npm_name(entry.resolved).unwrap_or(entry.name);
            ParsedPackage {
                ecosystem: PackageEcosystem::Npm,
                name: name.to_owned(),
                version: Some(entry.version.to_owned()),
                source_type: "lockfile",
                dependency_scope: "unknown",
            }
        })
        .collect())
}

fn parse_bun_lock(contents: &str) -> Result<(Vec<ParsedPackage>, bool), ParseFailure> {
    if contents.trim_start().starts_with('{') {
        let cleaned = strip_jsonc(contents);
        let value: JsonValue = serde_json::from_str(&cleaned).map_err(|_| ParseFailure)?;
        let root = value.as_object().ok_or(ParseFailure)?;
        let entries = root
            .get("packages")
            .or_else(|| root.get("workspaces"))
            .and_then(JsonValue::as_object)
            .ok_or(ParseFailure)?;
        let mut packages = Vec::new();
        let mut package_keys = Vec::new();
        let mut needs_review = false;
        for (key, item) in entries {
            if let Some(locator) = item
                .as_array()
                .and_then(|items| items.first())
                .and_then(JsonValue::as_str)
            {
                let Some((name, source)) = split_bun_locator(locator) else {
                    needs_review = true;
                    continue;
                };
                if is_local_bun_source(source) {
                    continue;
                }
                let (name, version) = if let Some(alias) = source.strip_prefix("npm:") {
                    let Some((target, version)) = split_bun_locator(alias) else {
                        needs_review = true;
                        continue;
                    };
                    (target, version)
                } else {
                    (name, source)
                };
                if !is_npm_version(version) {
                    needs_review = true;
                    continue;
                }
                push_package(
                    &mut packages,
                    PackageEcosystem::Npm,
                    name,
                    Some(version),
                    "lockfile",
                );
                package_keys.push(key.clone());
            } else if let Some(version) = item.get("version").and_then(JsonValue::as_str) {
                if key.contains("node_modules/") && is_npm_version(version) {
                    if let Some(name) = item
                        .get("name")
                        .and_then(JsonValue::as_str)
                        .or_else(|| npm_name_from_node_modules_path(key))
                    {
                        push_package(
                            &mut packages,
                            PackageEcosystem::Npm,
                            name,
                            Some(version),
                            "lockfile",
                        );
                        package_keys.push(key.clone());
                    } else {
                        needs_review = true;
                    }
                } else if root.get("packages").is_some()
                    || (key.contains("node_modules/") && !is_local_bun_source(version))
                {
                    needs_review = true;
                }
            } else if root.get("packages").is_some() {
                needs_review = true;
            }
        }
        let (runtime, development) = bun_dependency_reachability(&value);
        for (package, key) in packages.iter_mut().zip(package_keys) {
            package.dependency_scope = if runtime.contains(&key) {
                "runtime"
            } else if development.contains(&key) {
                "development"
            } else {
                "unknown"
            };
        }
        return Ok((packages, needs_review));
    }
    let lockfile = yarn_lock_parser::parse_str(contents).map_err(|_| ParseFailure)?;
    if lockfile.generator != yarn_lock_parser::Generator::Bun {
        return Err(ParseFailure);
    }
    Ok((
        lockfile
            .entries
            .into_iter()
            .filter(|entry| {
                !entry.name.is_empty() && !entry.version.is_empty() && !is_workspace_entry(entry)
            })
            .map(|entry| {
                let name = resolved_npm_name(entry.resolved).unwrap_or(entry.name);
                ParsedPackage {
                    ecosystem: PackageEcosystem::Npm,
                    name: name.to_owned(),
                    version: Some(entry.version.to_owned()),
                    source_type: "lockfile",
                    dependency_scope: "unknown",
                }
            })
            .collect(),
        false,
    ))
}

fn bun_dependency_reachability(value: &JsonValue) -> (HashSet<String>, HashSet<String>) {
    let mut graph = HashMap::<String, Vec<String>>::new();
    if let Some(entries) = value.get("packages").and_then(JsonValue::as_object) {
        let keys = entries.keys().cloned().collect::<HashSet<_>>();
        for (key, item) in entries {
            let metadata = item
                .as_array()
                .and_then(|items| items.iter().skip(1).find(|item| item.is_object()))
                .or_else(|| item.is_object().then_some(item));
            graph.entry(key.clone()).or_default().extend(
                ["dependencies", "optionalDependencies", "peerDependencies"]
                    .into_iter()
                    .filter_map(|section| metadata?.get(section)?.as_object())
                    .flat_map(|deps| deps.keys())
                    .filter_map(|name| bun_resolve_key(&keys, Some(key), name)),
            );
        }
        let mut runtime_roots = Vec::new();
        let mut development_roots = Vec::new();
        if let Some(workspaces) = value.get("workspaces").and_then(JsonValue::as_object) {
            for workspace in workspaces.values() {
                for section in ["dependencies", "optionalDependencies", "peerDependencies"] {
                    if let Some(deps) = workspace.get(section).and_then(JsonValue::as_object) {
                        runtime_roots.extend(
                            deps.keys()
                                .filter_map(|name| bun_resolve_key(&keys, None, name)),
                        );
                    }
                }
                if let Some(deps) = workspace
                    .get("devDependencies")
                    .and_then(JsonValue::as_object)
                {
                    development_roots.extend(
                        deps.keys()
                            .filter_map(|name| bun_resolve_key(&keys, None, name)),
                    );
                }
            }
        }
        return (
            reachable_packages(runtime_roots, &graph),
            reachable_packages(development_roots, &graph),
        );
    }
    (HashSet::new(), HashSet::new())
}

fn bun_resolve_key(keys: &HashSet<String>, parent: Option<&str>, name: &str) -> Option<String> {
    let mut prefix = parent;
    while let Some(current) = prefix {
        let candidate = format!("{current}/{name}");
        if keys.contains(&candidate) {
            return Some(candidate);
        }
        prefix = current
            .rsplit_once('/')
            .map(|(ancestor, _)| ancestor)
            .filter(|ancestor| keys.contains(*ancestor));
    }
    keys.contains(name).then(|| name.to_owned())
}

fn reachable_packages(roots: Vec<String>, graph: &HashMap<String, Vec<String>>) -> HashSet<String> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::from(roots);
    while let Some(name) = queue.pop_front() {
        if visited.insert(name.clone())
            && let Some(dependencies) = graph.get(&name)
        {
            queue.extend(dependencies.iter().cloned());
        }
    }
    visited
}

fn split_bun_locator(locator: &str) -> Option<(&str, &str)> {
    let separator = if locator.starts_with('@') {
        let slash = locator.find('/')?;
        locator[slash + 1..]
            .find('@')
            .map(|index| slash + 1 + index)?
    } else {
        locator.find('@')?
    };
    let (name, source) = locator.split_at(separator);
    (!name.is_empty() && !source[1..].is_empty()).then_some((name, &source[1..]))
}

fn is_local_bun_source(source: &str) -> bool {
    ["workspace:", "link:", "file:", "portal:"]
        .iter()
        .any(|prefix| source.starts_with(prefix))
}

fn is_npm_version(source: &str) -> bool {
    source.starts_with(|c: char| c.is_ascii_digit())
        && source
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".+-".contains(c))
}

// Bun text locks allow comments and trailing commas; preserve string contents verbatim.
fn strip_jsonc(contents: &str) -> String {
    let bytes = contents.as_bytes();
    let mut output = bytes.to_vec();
    let mut index = 0;
    let mut quoted = false;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else if byte == b'"' {
            quoted = true;
        } else if byte == b'/' && index + 1 < bytes.len() && bytes[index + 1] == b'/' {
            while index < bytes.len() && bytes[index] != b'\n' {
                output[index] = b' ';
                index += 1;
            }
            continue;
        } else if byte == b'/' && index + 1 < bytes.len() && bytes[index + 1] == b'*' {
            output[index] = b' ';
            index += 1;
            output[index] = b' ';
            index += 1;
            while index + 1 < bytes.len() && !(bytes[index] == b'*' && bytes[index + 1] == b'/') {
                if bytes[index] != b'\n' {
                    output[index] = b' ';
                }
                index += 1;
            }
            if index + 1 < bytes.len() {
                output[index] = b' ';
                output[index + 1] = b' ';
                index += 2;
            }
            continue;
        }
        index += 1;
    }
    quoted = false;
    escaped = false;
    for index in 0..output.len() {
        let byte = output[index];
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else if byte == b'"' {
            quoted = true;
        } else if byte == b',' {
            let mut next = index + 1;
            while next < output.len() && output[next].is_ascii_whitespace() {
                next += 1;
            }
            if next < output.len() && (output[next] == b'}' || output[next] == b']') {
                output[index] = b' ';
            }
        }
    }
    String::from_utf8(output).unwrap_or_default()
}

fn is_workspace_entry(entry: &yarn_lock_parser::Entry<'_>) -> bool {
    entry.resolved.contains("workspace:")
        || entry.resolved.contains("portal:")
        || entry.resolved.contains("link:")
        || entry.descriptors.iter().any(|(_, selector)| {
            selector.starts_with("workspace:")
                || selector.starts_with("portal:")
                || selector.starts_with("link:")
        })
}

fn resolved_npm_name(resolved: &str) -> Option<&str> {
    let (name, _) = resolved.split_once("@npm:")?;
    (!name.is_empty()).then_some(name)
}

fn parse_poetry_lock(contents: &str) -> Result<Vec<ParsedPackage>, ParseFailure> {
    let value: toml::Value = toml::from_str(contents).map_err(|_| ParseFailure)?;
    let entries = value
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or(ParseFailure)?;
    let mut packages = Vec::new();
    for item in entries {
        let Some(name) = item.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        let Some(version) = item.get("version").and_then(toml::Value::as_str) else {
            continue;
        };
        push_package(
            &mut packages,
            PackageEcosystem::Pypi,
            name,
            Some(version),
            "lockfile",
        );
        if let Some(package) = packages.last_mut() {
            let category = item.get("category").and_then(toml::Value::as_str);
            let groups = item.get("groups").and_then(toml::Value::as_array);
            package.dependency_scope = if category == Some("dev")
                || groups.is_some_and(|groups| {
                    !groups.is_empty() && groups.iter().all(|group| group.as_str() != Some("main"))
                }) {
                "development"
            } else if category == Some("main")
                || groups
                    .is_some_and(|groups| groups.iter().any(|group| group.as_str() == Some("main")))
            {
                "runtime"
            } else {
                "unknown"
            };
        }
    }
    Ok(packages)
}

fn parse_uv_lock(contents: &str) -> Result<Vec<ParsedPackage>, ParseFailure> {
    let value: toml::Value = toml::from_str(contents).map_err(|_| ParseFailure)?;
    let entries = value
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or(ParseFailure)?;
    let mut packages = Vec::new();
    for item in entries {
        let Some(name) = item.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        let Some(version) = item.get("version").and_then(toml::Value::as_str) else {
            continue;
        };
        let local = item
            .get("source")
            .and_then(toml::Value::as_table)
            .is_some_and(|source| {
                source.contains_key("editable")
                    || source.contains_key("directory")
                    || source.get("virtual").and_then(toml::Value::as_bool) == Some(true)
            });
        if !local {
            push_package(
                &mut packages,
                PackageEcosystem::Pypi,
                name,
                Some(version),
                "lockfile",
            );
        }
    }
    Ok(packages)
}

fn parse_pipfile_lock(contents: &str) -> Result<Vec<ParsedPackage>, ParseFailure> {
    let value: JsonValue = serde_json::from_str(contents).map_err(|_| ParseFailure)?;
    let root = value.as_object().ok_or(ParseFailure)?;
    let mut packages = Vec::new();
    for section in ["default", "develop"] {
        let Some(entries) = root.get(section) else {
            continue;
        };
        let entries = entries.as_object().ok_or(ParseFailure)?;
        for (name, item) in entries {
            let Some(item) = item.as_object() else {
                return Err(ParseFailure);
            };
            let version = item
                .get("version")
                .and_then(JsonValue::as_str)
                .map(|version| {
                    version
                        .strip_prefix("===")
                        .or_else(|| version.strip_prefix("=="))
                        .unwrap_or(version)
                });
            push_package(
                &mut packages,
                PackageEcosystem::Pypi,
                name,
                version,
                "lockfile",
            );
        }
    }
    if !root.contains_key("default") && !root.contains_key("develop") {
        return Err(ParseFailure);
    }
    Ok(packages)
}

fn parse_composer_lock(contents: &str) -> Result<Vec<ParsedPackage>, ParseFailure> {
    let value: JsonValue = serde_json::from_str(contents).map_err(|_| ParseFailure)?;
    let root = value.as_object().ok_or(ParseFailure)?;
    let mut packages = Vec::new();
    for section in ["packages", "packages-dev"] {
        let Some(entries) = root.get(section) else {
            continue;
        };
        let entries = entries.as_array().ok_or(ParseFailure)?;
        for item in entries {
            let Some(name) = item.get("name").and_then(JsonValue::as_str) else {
                continue;
            };
            let Some(version) = item.get("version").and_then(JsonValue::as_str) else {
                continue;
            };
            push_package(
                &mut packages,
                PackageEcosystem::Composer,
                name,
                Some(version),
                "lockfile",
            );
        }
    }
    if !root.contains_key("packages") && !root.contains_key("packages-dev") {
        return Err(ParseFailure);
    }
    Ok(packages)
}

fn parse_go_sum(contents: &str) -> Result<Vec<ParsedPackage>, ParseFailure> {
    let mut packages = Vec::new();
    for line in contents.lines().filter(|line| !line.trim().is_empty()) {
        let mut columns = line.split_whitespace();
        let Some(module) = columns.next() else {
            return Err(ParseFailure);
        };
        let Some(version) = columns.next() else {
            return Err(ParseFailure);
        };
        let Some(checksum) = columns.next() else {
            return Err(ParseFailure);
        };
        if columns.next().is_some() || !checksum.starts_with("h1:") {
            return Err(ParseFailure);
        }
        if version.ends_with("/go.mod") {
            continue;
        }
        push_package(
            &mut packages,
            PackageEcosystem::Golang,
            module,
            Some(version),
            "lockfile",
        );
    }
    Ok(packages)
}

fn parse_go_mod(contents: &str) -> Result<Vec<ParsedPackage>, ParseFailure> {
    let parsed = gomod_parser::GoMod::from_str(contents).map_err(|_| ParseFailure)?;
    let mut packages = Vec::new();
    for dependency in parsed.require {
        push_package(
            &mut packages,
            PackageEcosystem::Golang,
            &dependency.module.module_path,
            Some(&dependency.module.version),
            "manifest",
        );
    }
    Ok(packages)
}

fn parse_cargo_lock(contents: &str) -> Result<Vec<ParsedPackage>, ParseFailure> {
    let lockfile = CargoLockfile::from_str(contents).map_err(|_| ParseFailure)?;
    Ok(lockfile
        .packages
        .into_iter()
        .filter(|package| package.source.is_some())
        .map(|package| ParsedPackage {
            ecosystem: PackageEcosystem::Cargo,
            name: package.name.to_string(),
            version: Some(package.version.to_string()),
            source_type: "lockfile",
            dependency_scope: "unknown",
        })
        .collect())
}

fn exact_python_version(specifiers: &str) -> Option<String> {
    let version = specifiers
        .strip_prefix("===")
        .or_else(|| specifiers.strip_prefix("=="))?;
    if version.is_empty() || version.contains(['*', ',']) {
        None
    } else {
        Some(version.to_owned())
    }
}

fn strip_requirement_comment(line: &str) -> &str {
    line.char_indices()
        .find(|(index, character)| {
            *character == '#' && (*index == 0 || line.as_bytes()[index - 1].is_ascii_whitespace())
        })
        .map_or(line, |(index, _)| &line[..index])
}

fn strip_hash_options(line: &str) -> &str {
    line.find(" --hash")
        .map_or(line, |index| line[..index].trim_end())
}

fn push_package(
    packages: &mut Vec<ParsedPackage>,
    ecosystem: PackageEcosystem,
    name: &str,
    version: Option<&str>,
    source_type: &'static str,
) {
    if name.trim().is_empty() {
        return;
    }
    packages.push(ParsedPackage {
        ecosystem,
        name: name.to_owned(),
        version: version.map(str::to_owned),
        source_type,
        dependency_scope: "unknown",
    });
}

#[cfg(test)]
mod tests {
    use super::{
        parse_bun_lock, parse_package_lock, parse_pnpm_lock, parse_poetry_lock,
        parse_requirement_line,
    };

    #[test]
    fn scopes_only_proven_development_dependencies() {
        let npm = parse_package_lock(r#"{"packages":{"":{},"node_modules/dev":{"version":"1.0.0","dev":true},"node_modules/run":{"version":"1.0.0","dev":false},"node_modules/uncertain":{"version":"1.0.0"}}}"#).unwrap();
        assert_eq!(
            npm.iter()
                .find(|item| item.name == "dev")
                .unwrap()
                .dependency_scope,
            "development"
        );
        assert_eq!(
            npm.iter()
                .find(|item| item.name == "run")
                .unwrap()
                .dependency_scope,
            "runtime"
        );
        assert_eq!(
            npm.iter()
                .find(|item| item.name == "uncertain")
                .unwrap()
                .dependency_scope,
            "unknown"
        );

        let pnpm = parse_pnpm_lock(
            "packages:\n  /dev@1.0.0:\n    dev: true\n  /run@1.0.0:\n    dev: false\n",
        )
        .unwrap();
        assert_eq!(pnpm[0].dependency_scope, "development");
        assert_eq!(pnpm[1].dependency_scope, "runtime");

        let poetry = parse_poetry_lock("[[package]]\nname = 'dev'\nversion = '1.0.0'\ngroups = ['dev']\n[[package]]\nname = 'run'\nversion = '1.0.0'\ngroups = ['main']\n").unwrap();
        assert_eq!(poetry[0].dependency_scope, "development");
        assert_eq!(poetry[1].dependency_scope, "runtime");
    }

    #[test]
    fn bun_scope_follows_dependency_graph_and_runtime_wins() {
        let fixture = r#"{"workspaces":{"":{"dependencies":{"run":"1"},"devDependencies":{"tool":"1"}}},"packages":{"run":["run@1.0.0","",{"dependencies":{"shared":"1"}}],"tool":["tool@1.0.0","",{"dependencies":{"dev-child":"1","shared":"1"}}],"shared":["shared@1.0.0","",{}],"dev-child":["dev-child@1.0.0","",{}],"orphan":["orphan@1.0.0","",{}]}}"#;
        let (packages, _) = parse_bun_lock(fixture).unwrap();
        let scope = |name| {
            packages
                .iter()
                .find(|item| item.name == name)
                .unwrap()
                .dependency_scope
        };
        assert_eq!(scope("run"), "runtime");
        assert_eq!(scope("shared"), "runtime");
        assert_eq!(scope("tool"), "development");
        assert_eq!(scope("dev-child"), "development");
        assert_eq!(scope("orphan"), "unknown");
    }

    #[test]
    fn bun_nested_versions_keep_separate_scopes() {
        let fixture = r#"{"workspaces":{"":{"dependencies":{"app":"1"},"devDependencies":{"tool":"1"}}},"packages":{"app":["app@1.0.0","",{"dependencies":{"tar":"^7"}}],"tool":["tool@1.0.0","",{"dependencies":{"tar":"^6"}}],"tar":["tar@7.0.0","",{}],"tool/tar":["tar@6.0.0","",{}]}}"#;
        let (packages, _) = parse_bun_lock(fixture).unwrap();
        assert_eq!(
            packages
                .iter()
                .find(|item| item.version.as_deref() == Some("7.0.0"))
                .unwrap()
                .dependency_scope,
            "runtime"
        );
        assert_eq!(
            packages
                .iter()
                .find(|item| item.version.as_deref() == Some("6.0.0"))
                .unwrap()
                .dependency_scope,
            "development"
        );
    }

    #[test]
    fn parses_npm_lockfile_v1_nested_dependencies() {
        let fixture = r#"{
            "lockfileVersion": 1,
            "dependencies": {
                "parent": {
                    "version": "1.0.0",
                    "dependencies": {
                        "child": { "version": "2.0.0" }
                    }
                }
            }
        }"#;
        let packages = parse_package_lock(fixture).expect("valid npm v1 lockfile");
        let mut purls = packages
            .iter()
            .map(|package| {
                crate::purl::package_url(
                    package.ecosystem,
                    &package.name,
                    package.version.as_deref(),
                )
                .expect("valid package URL")
            })
            .collect::<Vec<_>>();
        purls.sort();
        assert_eq!(purls, ["pkg:npm/child@2.0.0", "pkg:npm/parent@1.0.0"]);
    }

    #[test]
    fn parses_scoped_pnpm_lock_locators_from_both_lockfile_generations() {
        let v6 = "lockfileVersion: '6.0'\npackages:\n  /@scope/pkg/2.3.4:\n    resolution: {integrity: sha512-test}\n";
        let v9 = "lockfileVersion: '9.0'\nimporters:\n  .: {}\npackages:\n  '@scope/pkg@2.3.4(peer@1.0.0)':\n    resolution: {integrity: sha512-test}\nsnapshots:\n  '@scope/pkg@2.3.4(peer@1.0.0)': {}\n";
        let v6_peer = "lockfileVersion: '6.0'\npackages:\n  /@scope/pkg@2.3.4_react@18.0.0:\n    resolution: {integrity: sha512-test}\n";

        for fixture in [v6, v9, v6_peer] {
            let packages = parse_pnpm_lock(fixture).expect("valid pnpm lockfile");
            assert_eq!(packages.len(), 1, "{fixture}");
            assert_eq!(packages[0].name, "@scope/pkg");
            assert_eq!(packages[0].version.as_deref(), Some("2.3.4"));
        }
    }

    #[test]
    fn requirements_only_claim_versions_for_exact_pins() {
        let pinned = parse_requirement_line("Requests[security]==2.31.0 ; python_version >= '3.9'")
            .expect("valid requirement")
            .expect("package");
        let ranged = parse_requirement_line("urllib3>=1.26,<3")
            .expect("valid requirement")
            .expect("package");
        assert_eq!(pinned.name, "requests");
        assert_eq!(pinned.version.as_deref(), Some("2.31.0"));
        assert_eq!(ranged.version, None);
    }
}
