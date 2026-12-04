Public NIST ACVP ML-DSA-65 test data from usnistgov/ACVP-Server, commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`. The filenames identify the mode
and the hex field decoded into each binary file.

| Source under gen-val/json-files | Group | Case | Expected result |
| --- | ---: | ---: | --- |
| ML-DSA-keyGen-FIPS204/internalProjection.json | 2 | 26 | Key generation reproduces pk |
| ML-DSA-sigGen-FIPS204/internalProjection.json | 3 | 45 | Valid external pure signature with empty context |
| ML-DSA-sigVer-FIPS204/internalProjection.json | 3 | 40 | Invalid external pure signature with empty context |
