.PHONY: ui build validate test-ground-truth eval-ground-truth

# Start the UI dev server and open it in the browser. Edits under data/ hot-reload.
ui: ui/node_modules
	cd ui && npm run dev -- --open

# Type-check and build the UI into ui/dist.
build: ui/node_modules
	cd ui && npm run build

# Validate data/images/*.json and data/scenarios/*.json. Pass FILES="data/images/x.json" to scope.
validate:
	uv run scripts/validate_data.py $(FILES)

# Build the ground-truth images and assert what each process really loads (needs Docker).
test-ground-truth:
	uv run --with pytest pytest tests/ground_truth

# Run the scan-image-cbom skill (Claude CLI, MODEL=opus is the latest Opus) on every ground-truth image
# in a clean sandbox and score the CBOMs against tests/ground_truth/*/ground_truth.json.
MODEL ?= opus
eval-ground-truth:
	uv run tests/ground_truth/scan_eval.py --model $(MODEL)

ui/node_modules: ui/package.json ui/package-lock.json
	cd ui && npm install
	@touch $@
