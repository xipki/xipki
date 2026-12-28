# XiPKI Setup

| Folder   | Content                                     |
|----------|---------------------------------------------|
| `x509`   | Configuration files and scripts for X.509   |
| `c509`   | Configuration files and scripts for C509    |
| `shared` | Files common to X.509 and C509              |
| `docs`   | Licenses, README and change log of XiPKI     |

- For X.509, go to the folder `x509`, for C509 to the folder `c509`.
- Follow the instructions in the file `INSTALL.md`, or run `./demo.sh` to try the demo.

`prepare.sh` (also called by `demo.sh`) copies the files in `shared` to the folder `x509` or `c509`
when it is called the first time. Later changes in `shared` have no effect on this folder any more.
X.509 and C509 can be prepared side by side.
