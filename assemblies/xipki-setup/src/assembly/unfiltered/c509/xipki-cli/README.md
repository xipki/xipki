## How to start XiPKI CLI

`bin/xipki`

Each command in a script file (e.g. my.script) is printed while it executes. To turn this off:

```text
set SCRIPT_TRACE false
source my.script
```

## Available Commands

Call `help` in the xipki shell.

## Enroll/Revoke Certificate

* EST  
  Use an EST client that supports C509 certificates (`application/cose-c509-pkcs10+cbor`).

  An example script is available under `xipki/client-script/est-client.script`.
  It can be executed in the CLI as follows:
    - `source xipki/client-script/est-client.script`

* REST API  
  An example script is available under `xipki/client-script/rest-client.script`.
  It can be executed in the CLI as follows:
    - `source xipki/client-script/rest-client.script` (use argument 'help' to print the usage)
