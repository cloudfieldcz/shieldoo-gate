-- Component package inventory: the (ecosystem, name, version) tuples of the
-- packages listed in a component's latest successful SBOM. Rewritten by
-- ScanService.Run from the already SHA-256-verified SBOM body, so the artifact
-- list can map artifacts to components without reading SBOM blobs.
--
-- ecosystem uses gate ecosystem ids (pypi, npm, maven, nuget, rubygems, go);
-- name is the lowercased match key in artifacts.name shape (PEP 503 for pypi,
-- "group:artifact" for maven, "@scope/name" for npm). Informational only —
-- never consulted by policy or serving decisions.
CREATE TABLE IF NOT EXISTS component_packages (
    component_id BIGINT  NOT NULL REFERENCES components(id) ON DELETE CASCADE,
    ecosystem    TEXT    NOT NULL,
    name         TEXT    NOT NULL,
    version      TEXT    NOT NULL,
    PRIMARY KEY (component_id, ecosystem, name, version)
);

-- Batch lookup for the visible artifact page (name IN (...)).
CREATE INDEX IF NOT EXISTS idx_component_packages_name ON component_packages(name, ecosystem, version);
