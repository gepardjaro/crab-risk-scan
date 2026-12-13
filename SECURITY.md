# Security policy

## Reporting a vulnerability

If you suspect a vulnerability in CRAB itself, [report it privately on GitHub](https://github.com/jarhu/crab-risk-scan/security/advisories/new). Please keep the details out of public issues, discussions and pull requests while we investigate.

Include what you know:

- The CRAB version or commit and the affected component, such as the CLI, CI runner or WebUI.
- What happened, who could be affected and what access or configuration is required.
- Steps to reproduce the issue, preferably with a small synthetic example. Remove credentials, private source code and personal data before sharing.

If CRAB finds a vulnerability in a repository you scanned, follow that repository’s reporting policy. For an ordinary false positive or missed detection, [open a CRAB issue](https://github.com/jarhu/crab-risk-scan/issues) with a sanitized example.

## What to expect

CRAB is maintained by volunteers. We review reports as time permits and follow up in the private GitHub thread. For confirmed vulnerabilities, we coordinate disclosure with the reporter and publish an advisory when a fix or workaround is available. If you have a disclosure date in mind, include it in your report.

Security fixes target the latest release. If you found the issue on an older version, you’re still welcome to report it.

## Assessing CRAB before you deploy it

The [security assessment](docs/security-assessment.md) helps you decide whether and how to run CRAB in your organization. It compares the deployment models by privileges, data flows, trust boundaries and residual risks, explains why CRAB starts processes, runs PowerShell, writes files and opens connections, shows how to verify who published a release, separates released controls from proposed ones and ends with a review checklist.
