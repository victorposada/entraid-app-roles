# entraid-app-roles

CLI tool that requests an OAuth2 access token from Microsoft Entra ID (Azure AD) using the `client_credentials` flow, decodes the JWT payload, and prints selected claims (`app_displayname`, `tid`, `roles`) in YAML format.

## Setup

Create a `.env` file in the project root:

```env
AZURE_TENANT_ID=your-tenant-id
AZURE_CLIENT_ID=your-client-id
AZURE_CLIENT_SECRET=your-client-secret
AZURE_SCOPE=https://graph.microsoft.com/.default
```

## Example Output

```yaml
app_displayname: my-app
tid: 00000000-0000-0000-0000-000000000000
roles:
    - Role.Read.All
```