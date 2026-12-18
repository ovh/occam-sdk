# Tests not in this tree

The SDK's suite has more tests than this public tree carries. The files
below are left out because they cannot run without the source
repository; they run there before every publication. A green run of
the tests in this directory says nothing about what they cover.

| Test file | Why it is not here |
|---|---|
| `test_agents_md.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_cli_options_documented.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_client.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_docs_version.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_fail_codes.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_firmware.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_getting_started.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_gpu_binding.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_host.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_image.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_image_assets.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_inference_binding.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_inference_node.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_k8s.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_k8s_allowlist.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_k8s_binding.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_k8s_controller.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_k8s_cri_reader.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_k8s_host.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_k8s_join.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_k8s_node.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_k8s_pod.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_k8s_upgrade.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_measurement_withdrawal.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_okms_release.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_onboard_tenant.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_policy_gpu.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_public_ready.py` | a guard of this publication itself, run before every export |
| `test_release_receipt.py` | reads a vector this tree does not carry: its signed receipts name an internal tenant |
| `test_sdk_against_repository.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_sdk_hardening_20261101.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_secret_split.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_tcb_posture_vectors.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_tdx_image.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_tdx_xcheck.py` | imports a test helper that is left out |
| `test_tenant_signing.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
| `test_testing_kit.py` | reads files of the source repository (the service, its tools or its deployment), which is not public |
