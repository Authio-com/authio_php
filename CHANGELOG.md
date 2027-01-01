# Changelog

All notable changes to `authio/authio-php` are documented here. This project
adheres to [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] — 2027-01-01

### Breaking
- Token verification requires `project_id`. Without it (and with no `AUTHIO_PROJECT_ID`), `verifyToken` throws `AuthioException` with code `authio.project_id_required` instead of emitting a warning and accepting tokens from any Authio project. Set `project_id` or `AUTHIO_PROJECT_ID`. To opt out on purpose, pass `allow_any_project => true`.
