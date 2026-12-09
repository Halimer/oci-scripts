# Identity Domain App Analyzer
## Overview
This python scripts collects all apps in a identity domain and outputs a CSV and JSON (coming soon).

The CSV's `app_active` column indicates whether an app is enabled for runtime services such as OAuth and SAML. `True` means enabled, `False` means disabled, and a blank value means the status was not returned. It does not indicate recent usage.

## Setup
1. Download identity_domain_app_analyzer.py: [https://raw.githubusercontent.com/Halimer/oci-scripts/refs/heads/identity-domain-oauth-collector/domain-analyzer/identity_domain_app_analyzer.py](https://raw.githubusercontent.com/Halimer/oci-scripts/refs/heads/identity-domain-oauth-collector/domain-analyzer/identity_domain_app_analyzer.py)
```
wget https://raw.githubusercontent.com/Halimer/oci-scripts/refs/heads/identity-domain-oauth-collector/domain-analyzer/identity_domain_app_analyzer.py
```
1. Create a Python Virtual Environment with required modules
```
python3 -m venv python-venv
source python-venv/bin/activate
pip3 install oci
pip3 install pytz
pip3 install requests
```

## Sample Usage
### Running on a Local Machine with config file that is a profile call my_profile
`python identity_domain_app_analyzer.py -t my_profile`

### Running with session authentication
Create an OCI CLI session with `oci session authenticate`, then use the resulting profile, which must contain `security_token_file`, `key_file`, `tenancy`, and `region`:

`python identity_domain_app_analyzer.py -st -t PROFILE`

If `-t` is omitted, the `DEFAULT` profile is used. Renew an expired session with `oci session refresh --profile PROFILE`, or authenticate again if it cannot be refreshed.

### Running on in Cloud Shell
`python identity_domain_app_analyzer.py -dt`


### Running on an OCI Instance with Instance Princple
`python identity_domain_app_analyzer.py -ip`



## Flags
```
usage: identity_domain_app_analyzer.py [-h] [-t CONFIG_PROFILE] [-ip] [-dt] [-st]

options:
  -h, --help         show this help message and exit
  -t CONFIG_PROFILE  Config file section to use (tenancy profile)
  -ip                Use Instance Principals for Authentication
  -dt                Use Delegation Token for Authentication
  -st                Authenticate using Security Token
  ```

If multiple authentication flags are supplied, precedence is `-ip`, then `-dt`, then `-st`.
