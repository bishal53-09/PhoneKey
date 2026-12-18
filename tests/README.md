`make test` — protocol vector tests (`protocol/`), daemon + simulated Android phone + CLI + real libpam (`integration/`).
`common/sim_phone.py` is the simulated phone (software keys, scriptable misbehaviour). `security/` is covered inside `integration/` (hardening, replay, signatures).
