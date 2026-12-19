# Contributing

Contributions are welcome. If you want to work on Still, start by forking the repository and creating a branch for your change.

```console
git clone https://github.com/cococry/still
cd still
git checkout -b my-change
```

Before committing, build the project:

```console
./scripts/build.sh
```

This builds all native components, as CI does. Please fix any build errors before opening a pull request.

## Development Guidelines

When making changes:

- Keep commits focused and easy to review.
- Run `./scripts/format-c.sh` before committing.
- Avoid silencing compiler warnings unless there is a good reason.
- Prefer small pull requests over large unrelated changes.
- Include tests when the change affects behavior.
- Keep platform-specific code isolated where possible.
- Do not commit generated build artifacts from `build/`.

## Local Checks

The recommended local workflow is:

```console
./scripts/build.sh
```

The build should pass before a pull request is opened. If it fails, fix the reported issue and run it again.

You can also run individual checks manually:

```console
./scripts/format-c.sh --check
MLSPP_SOURCE_DIR=/path/to/mlspp ./still-mls/scripts/test-mls.sh --vectors-only
```

## Integration

Still uses GitHub Actions for continuous integration. The CI pipeline runs automatically on pushes and pull requests.

A pull request should pass CI before it is merged. The expected workflow is:

```console
git checkout main
git pull
git checkout -b my-feature
```

Make your changes, then run:

```console
./scripts/build.sh
```

Commit and push your branch:

```console
git add .
git commit -m "Describe the change"
git push -u origin my-feature
```

Then open a pull request on GitHub. The CI pipeline will run automatically. If the pipeline fails, check the error output, fix the issue locally, run `./scripts/build.sh` again, and push the fix.

The goal is that `main` always stays buildable, formatted, lint-clean, and tested.

## Pull Request Checklist

Before opening a pull request, make sure that:

- `./scripts/build.sh` passes locally.
- The code is formatted.
- The code is documented and commented (more info [here](#documenting-code)) 
- Compiler warnings are fixed or intentionally allowed with a clear reason.
- Behavior changes are covered by tests where practical.
- The pull request description explains what changed and why.

**If your contribution changes parts of `still-server/`**:
- Make sure you ran `scripts/format-c.sh` before submitting your PR

## Pull Request Commit Messages

Preferred format:

```text
type: short description
```

Valid types:

```text 
feat - new feature
fix - bug fix
docs - documentation only
test - tests only
refactor - code cleanup without behavior change
style - formatting only
ci - CI/workflow changes
```

## Documenting Code 

Any struct declaration, enum declaration and function definition 
that will be used directly by or are inside files in `ui/`, `main.c`, or `core/app.c`
must be documented with doc comments. 

Struct fields must only be specifically documented when their purpose is not obvious. 

Doc comments for internal APIs, structs, enums, or function implementations that are never directly interfaced with by the aforementioned files are not necessary.

Implementation comments, meaning comments inside functions should 
generally be provided if the code-flow is not obvious.  

### Examples

**Implementation comments:**

```c
/* merge adjacent ranges so fallback glyphs can be shaped together */
if (range.start <= last.end) {
  last.end = MAX(last.end, range.end);
}
```
Comments are only provided to explain non-obvious parts of the code.

**Struct doc comments:**

```c
/** Represents a color using red, green, blue and alpha components. */
struct color_t {
  float r, g, b, a;
};
```
Self-explanatory struct fields are not documented.

**Enum doc comments:**

```c
/** Expected update frequency of a GPU buffer. */
enum buffer_usage_t {
  BUFFER_USAGE_STATIC,
  BUFFER_USAGE_DYNAMIC,
  BUFFER_USAGE_STAGING
};
```
The purpose of the enum is briefly explained.
Fields are only documented when not obvious.
