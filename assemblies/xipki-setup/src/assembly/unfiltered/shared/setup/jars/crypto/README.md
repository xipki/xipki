The jars in the folder `shared/setup/jars/crypto` may be deleted and replaced by other crypto
backends. This must be done before the first call of `prepare.sh` in the folder `x509` or `c509`.

To replace the backend later, unpack the binary to a new folder and start again: `prepare.sh`
copies the jars to the libraries and WAR files, but does not remove the jars of the former backend
there.

The backend `jdk` (the default) requires Java 25 or later. On Java 11 to 24, replace it by the
backend `bc` or `bc-fips`. The backend `bc-fips` always runs in the approved-only mode of
BC-FIPS.
