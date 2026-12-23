# Configure production Cloud recovery return destination

## Scope

Set the trusted Harbor Cloud sign-in URL in the production Helm values so Core can render its `from_cloud=1` recovery return link when the Cloud session has no validated `ReturnTo`.

## Validation

- Run focused dashboard recovery return-link tests.
- Render the production Helm values and verify the management ConfigMap contains the HTTPS destination.
