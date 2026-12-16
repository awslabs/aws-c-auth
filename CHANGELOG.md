# Changelog

## [1.2.1] — 2026-12-16

### Fixes
- Retry credentials requests when the connection fails to open.

## [1.2.0] — 2026-12-10

### Possible Breaking Changes
- The default credentials provider chain now passes its proxy settings to the profile provider, so a profile that assumes a role sends its STS requests through the proxy. `aws_credentials_provider_profile_options.proxy_ev_settings` is now a pointer to `const`: code that writes through it, or reads it into a non-const pointer, needs a `const` qualifier.
- The STS web identity, STS and profile credentials providers accept a `retry_strategy`; the profile provider passes it on to the STS and web identity providers it creates. STS web identity now retries with the standard retry strategy by default: up to four attempts with backoff, covering 5xx, throttling and stream errors, instead of up to three immediate attempts.

### Fixes
- The STS web identity credentials provider honours `AWS_USE_FIPS_ENDPOINT` and the profile's `use_fips_endpoint`: when either is true it calls `sts-fips.<region>.<suffix>`. `us-gov-*` regions keep `sts.<region>.amazonaws.com`, and an `AWS_ENDPOINT_URL_STS` or `endpoint_url` override still takes precedence.
- The IMDS client accepts IMDSv2 tokens longer than 64 bytes, such as those issued by IAM Roles Anywhere's credential helper.

## [1.0.0]

Official release of 1.0.0.
