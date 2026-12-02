# SYN443 product requirements

Specification 0.9. Each item appears once. The columns show which component registers link evidence for a status above `planned`. A partial implementation counts in its component. Product acceptance requires the checks specified for that item.

| Scope | Total | Both | Android only | Control Plane only | Neither |
| --- | ---: | ---: | ---: | ---: | ---: |
| Requirements | 292 | 135 | 57 | 87 | 13 |
| Acceptance scenarios | 98 | 21 | 16 | 29 | 32 |

## Component acceptance

Each cell counts items at that exact status in the component register. Scenarios spanning Android and the Control Plane also require the end-to-end checks specified for that scenario.

| Scope | Component | Planned | Partial | Implemented | Verified |
| --- | --- | ---: | ---: | ---: | ---: |
| Requirements | Android | 100 | 192 | 0 | 0 |
| Requirements | Control Plane | 70 | 222 | 0 | 0 |
| Acceptance scenarios | Android | 61 | 36 | 0 | 1 |
| Acceptance scenarios | Control Plane | 48 | 45 | 0 | 5 |

## Requirement families

| Scope | Total | Both | Android only | Control Plane only | Neither |
| --- | ---: | ---: | ---: | ---: | ---: |
| ARC | 7 | 5 | 1 | 0 | 1 |
| MOD | 10 | 10 | 0 | 0 | 0 |
| AUTH | 5 | 4 | 0 | 1 | 0 |
| ONB | 4 | 3 | 0 | 1 | 0 |
| SUB | 12 | 1 | 0 | 11 | 0 |
| EXT | 10 | 0 | 0 | 10 | 0 |
| CFG | 6 | 2 | 0 | 4 | 0 |
| PROV | 8 | 6 | 1 | 1 | 0 |
| PROTO | 4 | 1 | 0 | 3 | 0 |
| NB | 7 | 5 | 0 | 2 | 0 |
| OVL | 7 | 2 | 0 | 5 | 0 |
| MODE | 5 | 2 | 3 | 0 | 0 |
| AUTO | 10 | 0 | 9 | 0 | 1 |
| REC | 6 | 6 | 0 | 0 | 0 |
| ALG | 24 | 4 | 16 | 2 | 2 |
| BAD | 10 | 2 | 8 | 0 | 0 |
| RLP | 10 | 4 | 1 | 5 | 0 |
| ROUTE | 6 | 1 | 2 | 3 | 0 |
| CHECK | 7 | 2 | 4 | 1 | 0 |
| CHK | 12 | 12 | 0 | 0 | 0 |
| TEL | 12 | 8 | 2 | 2 | 0 |
| LOG | 7 | 7 | 0 | 0 | 0 |
| UI | 1 | 1 | 0 | 0 | 0 |
| EDIT | 12 | 6 | 1 | 4 | 1 |
| OWN | 6 | 1 | 1 | 4 | 0 |
| MOB | 8 | 4 | 1 | 3 | 0 |
| CHAT | 15 | 15 | 0 | 0 | 0 |
| SRV | 4 | 0 | 0 | 4 | 0 |
| SVC | 10 | 0 | 0 | 10 | 0 |
| ADB | 4 | 4 | 0 | 0 | 0 |
| BOOT | 15 | 5 | 2 | 6 | 2 |
| NFR | 8 | 1 | 3 | 2 | 2 |
| SEC | 12 | 5 | 1 | 2 | 4 |
| ENG | 8 | 6 | 1 | 1 | 0 |

## Trace an item

Download `product-requirements` from the CI run for this Control Plane revision. The CSV lists every requirement and acceptance scenario with both original status values. Look up the item ID in its component register for evidence and remaining scope.

- [Control Plane register](requirements-register.json)
- [Android register at 2aba5919627c](https://github.com/nd4y/syn443-android/blob/2aba5919627c604fd4b9d74a64d1c1584243510d/docs/requirements-register.json)
- [Technical specification](spec/TECHNICAL_SPEC_RU.md)
- [Live and release acceptance records](implementation-status.md)

To refresh Android coverage, set the reviewed revision in `docs/android-register-revision.txt` and `evidenceSnapshot.androidSource` in the Control Plane register. Check out that exact Android revision, then regenerate this page with `python3 tools/product_requirements.py /path/to/android/docs/requirements-register.json --write` and the console inventory with `python3 tools/android_engine_build.py /path/to/android --write`. The documents job checks both outputs against the pinned source.
