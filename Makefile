TF = terraform -chdir=terraform

.PHONY: init plan apply destroy test validate sample-findings fmt

init:            ; $(TF) init
fmt:             ; $(TF) fmt -recursive
validate:        ; $(TF) validate
plan:            ; $(TF) plan -out=tfplan
apply:           ; $(TF) apply tfplan
destroy:         ; $(TF) destroy
test:            ; python3 -m pytest -q tests
sample-findings: ; ./validation/generate_sample_findings.sh
test-events:     ; python3 validation/send_test_events.py
