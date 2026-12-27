# docs/demo

- `draw_atx_verify.py` makes `atx-verify-run.svg`, the picture the repository's README shows, from a real run of `atx-verify` in a clone of the newest version tag; it writes the capture `atx-verify-run.txt` and the record `atx-verify-run.json` beside it, and needs git and go.
- `record-atx-verify.sh` renders `atx-verify.gif` from `atx-verify.tape` and writes the record `atx-verify.json`; it needs a container service (docker), and `draw_atx_verify.py` needs none.
- `test_record_atx_verify.py` holds the tests of both scripts.
