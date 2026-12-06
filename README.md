# VeloKit

Zero-context multi-agent lane, baseline capability contract, Gate 1 pack, Gate 2 HIL runner (`VeloBench`), and tamper-proof Gate 3 mainline promotion orchestrator.

## Workflow (6 Commands)

```sh
# 1. Inspect current mainline baseline & capabilities
velokit status --json

# 2. Start an isolated lane (add --with-worktree when editing source code)
velokit lane start my-feature --from desktop-common --owner "agent-name" --with-worktree

# 3. Local contract verification & image packing (Gate 1, parallelizable)
velokit pack --lane my-feature --json

# 4. Run on physical device via VeloBench queue (Gate 2, serialized)
velokit run --lane my-feature --json --expect A.new_marker

# 5. Tamper-proof mainline merge (Gate 3, reads raw dump.bin directly)
velokit promote --lane my-feature --json

# 6. Rollback or cleanup
velokit rollback desktop-common --to-rev <N> --json
velokit lane clean my-feature
```

## Key Protections

- **Additive-Only Expectations**: `--expect` can add new markers but never drop baseline required markers.
- **Compressed `boot-args` Codec (`zba1:`)**: Compresses kernel boot arguments up to ~4095 bytes inside Apple's 1023-byte wire buffer and verifies compatibility against the kernel layer's `boot_args_compressed` capability flag.
- **Tamper-Proof `promote`**: Never trusts lane-local `evidence.json`; independently re-parses `VeloBench` raw `dump.bin` and `phase.log`, enforces `flock` serialization, performs 3-way semantic `boot-args` merging, and verifies source commits on `main` (configure `VELOKIT_XNU_REMOTE` for kernel-layer source provenance).
- **Hardware Guardrails**: Rejects dangerous `vc-text-scale=3`, enforces `WDT_BARK_MS=30000` / `WDT_BITE_MS=45000`, and requires `fastboot boot` only.

## Offline Verification

```sh
python3 -m unittest discover -s tests -v
```

## License

`BSD-2-Clause-Patent` — see [LICENSE](LICENSE).
