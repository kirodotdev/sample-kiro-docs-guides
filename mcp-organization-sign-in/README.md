# Okta test setup for Kiro organization sign-in

This folder holds the setup script for the Kiro guide [Set up organization sign-in for MCP servers with Okta](https://kiro.dev/docs/guides/organization-sign-in-okta/). The guide walks through every step. Use this README as a quick reference.

The script prepares an Okta test organization so that Kiro can connect to the Atlassian and AWS Model Context Protocol (MCP) servers with one organization sign-in, using Enterprise-Managed Authorization (EMA). Use it with test accounts only, not with a production identity configuration.

## What's included

| File | Purpose |
| --- | --- |
| `scripts/okta-ema-test-org.mjs` | Creates, or finds and reuses, the Okta applications, test user, AI agent, and resource connections. It can also deploy the AWS stack. Run it with `--delete` to remove the applications and the agent, and to deactivate the test user. |
| `scripts/okta-ema-test-org.example.json` | Example configuration. Copy it and fill in your own values. |
| `scripts/okta-ema-aws-role.yaml` | CloudFormation template for the AWS side: an IAM OIDC provider that trusts your Okta organization, and a view-only IAM role that only the test user can assume, and only through the client ID in `servers.awsSignIn.clientId`. |
| `scripts/main-module.mjs` | Helper that the script imports. |

## Requirements

- Node.js 20 or later. The script uses only Node.js built-in modules, so there is nothing to install.
- An Okta API token for a test organization.
- The AWS CLI with credentials for a test account, if you let the script deploy the AWS stack.

## Usage

Copy the example configuration and fill in your values:

```bash
cp scripts/okta-ema-test-org.example.json okta-ema-test-org.json
```

Set up the Okta organization. The script reads the Okta API token from the `OKTA_API_TOKEN` environment variable, and the password for a new test user from `OKTA_TEST_USER_PASSWORD`:

```bash
node scripts/okta-ema-test-org.mjs --config okta-ema-test-org.json
```

| Option | Effect |
| --- | --- |
| `--skip-aws` | Does not deploy the AWS stack. The script prints the deploy command instead. |
| `--yes` | Deploys the AWS stack without asking. |
| `--delete` | Removes the AI agent and the Okta applications, and deactivates the test user. To remove the user completely, delete it in Okta under **Directory > People**. |

The script changes only what is missing, so you can run it again safely.

## Protect the test user

The test user's sign-in reaches both the AWS role and the Atlassian MCP server, and the script gives it only a password. Check that the Kiro app (`Kiro-EMA` by default) uses an app sign-in policy that requires two factors, under **Security > Authentication Policies > App sign-in**. Okta's default policy, Any two factors, does. Then sign in as the test user right away and set up a second factor, such as a passkey, so no one else can enroll one first.

For simplicity, this tutorial gives the test user a password that you generate and the script sets through the Okta API. In a real organization, users usually come from your directory, and no one else knows their credentials. Best practice is to have users sign in with a phishing-resistant authenticator such as a passkey, or set their own password at first sign-in, and to require two factors for the Kiro application.

## Who can use the AWS role

The role trusts your Okta organization. Every administrator of that organization is fully trusted for the role: an administrator can sign in as the test user, change its assignments, or create another client with the same client ID. Keep the organization's administrators to people you would give the role's AWS access.

## Use a test Atlassian organization

The setup has you turn on enterprise-managed authentication in Atlassian Administration with your Okta test organization as the trusted identity provider. Atlassian applies this to the whole Atlassian organization, and it identifies users by their verified email address. Any administrator of the Okta organization can create a user with any email address, so do this only in an Atlassian organization created for testing, and turn it off when you finish.

## Keep credentials out of the repository

Do not put API tokens, passwords, or AWS credentials in `okta-ema-test-org.json`, and do not commit that file. The `.gitignore` in this folder excludes it.

## License

This sample is licensed under the Apache-2.0 License. See [LICENSE](../LICENSE).
