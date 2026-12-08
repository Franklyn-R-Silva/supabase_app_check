# Contributing to supabase_app_check

Thanks for stopping by. supabase_app_check has one maintainer, so every bug
report, question and pull request helps, and none of them has to be perfect: a
two-line issue is enough to start.

- **Something broke, you want a feature, or you have a question?**
  [Open an issue](https://github.com/Franklyn-R-Silva/supabase_app_check/issues/new/choose).
  Only "what happened" is required, and a blank issue is fine for a question.
- **Want to write code or docs?** Pick an issue labelled
  [`good first issue`](https://github.com/Franklyn-R-Silva/supabase_app_check/labels/good%20first%20issue)
  or [`help wanted`](https://github.com/Franklyn-R-Silva/supabase_app_check/labels/help%20wanted),
  and leave a comment saying you are on it so nobody duplicates the work. An
  idea of your own is welcome too; for a large change, open an issue first so
  we can agree on the shape before you spend the time.

Please be kind ([Code of Conduct](CODE_OF_CONDUCT.md)), and report security
problems [privately](SECURITY.md), not in an issue.

## Your first contribution in 5 minutes

You need Git and **Flutter 3.44 or newer**, the oldest version `pubspec.yaml`
supports; any current stable works. The SQL and Deno tests also need
**Docker**.

```sh
# Fork the repository on GitHub, then:
git clone https://github.com/<your-user>/supabase_app_check.git
cd supabase_app_check
flutter pub get

# The Dart suite: a fake platform channel, no Supabase project, device or emulator
flutter test -j 4

# The SQL suite: a throwaway Postgres 17 container, always removed afterwards
tool/test_sql.sh

# The Edge Function suite: a throwaway Deno 2.1.4 container, always removed afterwards
tool/test_deno.sh

git checkout -b fix/short-description
```

To try the client against a real Supabase project, see
[example/README.md](example/README.md).

Make the change, add a test next to similar ones (see [Tests](#tests)), push
the branch and open a pull request. That's it: CI runs every other check.

### Before you push

These catch nearly everything CI does (the full list is in
[What CI checks](#what-ci-checks)):

```sh
dart format .                  # auto-format
flutter analyze --fatal-infos  # static analysis; infos fail the build
flutter test -j 4              # the Dart suite
tool/test_sql.sh               # the SQL suite, if you touched supabase/app_check.sql
tool/test_deno.sh              # the Deno suite, if you touched supabase/functions/
# Deno formatting and lint, as CI runs them:
docker run --rm -v "$PWD/supabase:/work:ro" -w /work denoland/deno:2.1.4 fmt --check functions
docker run --rm -v "$PWD/supabase:/work:ro" -w /work denoland/deno:2.1.4 lint functions
```

`-j 4` caps the test runner at four files at a time, which keeps a laptop
responsive; leave it out on a machine with memory to spare.

### After you open the pull request

- **First PR here?** GitHub holds the CI run until the maintainer approves it.
  That is GitHub's default for forks, not a judgement on your change.
- **CI goes red and you don't know why?** Say so in the PR. Help is part of the
  review.
- **No version bump, no changelog entry needed.** Both are written when a
  release is cut, and you are credited there.
- With *Allow edits by maintainers* checked, small fixups (a doc line, a test
  name) can be pushed onto your branch instead of going back and forth.
- Draft PRs are welcome when you want feedback early.

## Changing the code

### Where things live

```
lib/          # The Flutter client: SupabaseAppCheck and the providers
android/      # The Kotlin plugin: Play Integrity
ios/          # The Swift plugin: App Attest
supabase/
  app_check.sql          # What apps run on their database: the app_check
                         # schema, verified(), consume() and the wrappers
                         # the Edge Function calls
  functions/
    app-check/           # The exchange Edge Function: challenge and exchange
    _shared/             # The verifiers and requireAppCheck()
  test/                  # The SQL suite
test/         # The Dart suite
tool/
  test_sql.sh            # Runs the SQL suite on Postgres 17 in Docker
  test_deno.sh           # Runs the Deno suite on Deno 2.1.4 in Docker
  banner.html            # The README banner and social preview
screenshots/  # The banner; pub.dev shows it as the package's screenshot
example/      # An app that reads one table behind App Check
docs/         # The guides the README links to
```

### Tests

A bug fix gets a test that fails without the fix, and every check at a trust
boundary gets a test that it refuses what it should.

- `tool/test_sql.sh` runs [`supabase/test/app_check_test.sql`](supabase/test/app_check_test.sql) on a throwaway `postgres:17-alpine` container (needs Docker).
- `tool/test_deno.sh` runs `deno test` on the `supabase/functions` folder in a throwaway `denoland/deno:2.1.4` container, the Deno version the Supabase Edge Runtime is based on (needs Docker and network access for the pinned `npm:`/`jsr:` imports). The handler runs against a fake PostgREST, Google and Cloudflare, with real App Attest attestations. A Deno test sits next to the code, as `<name>_test.ts`.
- `flutter test` runs the Dart side against a fake platform channel.

CI runs all three on every pull request and push to `main`.

The banner is `tool/banner.html`; the command that renders it is in its first
lines.

### Guidelines

- **The HTTP contract is a contract with apps already installed.** The
  `challenge` and `exchange` routes, their bodies and their error codes
  ([Reference](docs/reference.md#http-contract)) are what every installed
  version calls, and `requireAppCheck()` and `app_check.verified()` are what
  deployed functions and policies call. A change that breaks them, or the Dart
  API, is a breaking change; say so in the PR.
- **A failure never blocks the app.** The client sends the request without the
  header when it cannot get a token, and the backend decides.
- **Nothing an app sends is trusted before it is verified.** Limits and counts
  that run before verification (the body size, the rate limit) never rely on
  a value the client picks.
- `supabase/app_check.sql` must stay **re-runnable** (`if not exists`,
  `create or replace`): running it again changes nothing that is already
  right, and the SQL suite installs it twice to prove it.
- Imports in `supabase/functions/` are pinned to exact versions.
- A new runtime dependency needs a good reason: every app that installs the
  package pulls it in.
- All **public** members need `///` documentation comments, in **English**
  (pub.dev scores dartdoc coverage).
- Match the existing style; `analysis_options.yaml` is the source of truth.

### Commit messages

This project uses **Conventional Commits**, lowercase after the prefix
(`fix: keep the App Attest key on a 503`): they keep the history readable and
make the next version bump obvious at a glance. Don't let it block you; a
title can be fixed before merge.

| Prefix | When to use | Version effect |
|---|---|---|
| `feat: ...` | New feature | minor bump |
| `fix: ...` | Bug fix | patch bump |
| `feat!: ...` | Breaking change | major bump |
| `docs: ...` | Documentation only | no bump |
| `test: ...` | Adding/fixing tests | no bump |
| `refactor: ...` | Refactor without behavior change | no bump |
| `chore: ...` / `ci: ...` | Maintenance, CI, tooling | no bump |

### What CI checks

Every PR runs these (`.github/workflows/ci.yaml`), and a PR is merged only when
they are green:

| Check | What it runs |
|---|---|
| `flutter` | format, `flutter analyze --fatal-infos`, `flutter pub publish --dry-run`, the Dart suite |
| `android` | builds the example APK, which compiles the plugin's Kotlin |
| `ios` | builds the example app without signing, which compiles the plugin's Swift |
| `sql` | `tool/test_sql.sh` on Postgres 17 |
| `deno` | `deno fmt --check`, `deno lint` and `tool/test_deno.sh` on Deno 2.1.4 |

Pushes to `main` also run `scorecard` (`.github/workflows/scorecard.yml`, also
weekly): OpenSSF Scorecard grades how the repository is run and files every
gap under Security > Code scanning.

Actions in `.github/workflows/` are pinned to a full commit SHA with the version
as a trailing comment (`uses: owner/action@<sha> # vX.Y.Z`); Dependabot keeps
both up to date. A tag can be moved to point at other code; a SHA cannot.

## For maintainers

### Releasing

Releases go to pub.dev from a tag. Pushing `vX.Y.Z` runs
[`release.yaml`](.github/workflows/release.yaml): it checks that the tagged
commit is on `main` and that the tag, the `version:` in `pubspec.yaml` and the
top released section of `CHANGELOG.md` name the same version, runs all of CI
on the tagged commit, then publishes through pub.dev's automated publishing (a
short-lived GitHub OIDC token, no stored secret). Last, it creates the GitHub
Release from that version's section of `CHANGELOG.md` plus GitHub's generated
notes, grouped by PR label (`.github/release.yml`). A version with a `-`
(`0.2.0-dev`) is marked as a prerelease. Label PRs as they merge and the notes
sort themselves.

#### One-time setup

pub.dev only enables automated publishing for a package that already exists,
so the first version goes up by hand.

1. **Create the GitHub environment, before any tag is pushed.** *Settings >
   Environments > New environment* `pub.dev`. Under *Deployment branches and
   tags*, choose *Selected branches and tags* and add a **tag** rule `v*`, so
   only a run on a version tag can use it. A workflow that names an
   environment that does not exist creates it without any rule, so the first
   tag push must not come before this.

2. **Publish the first version by hand.** In one commit, set `version: 0.1.0`
   in `pubspec.yaml` and rename `## Unreleased` in `CHANGELOG.md` to
   `## 0.1.0`. Merge it, then from a clean checkout of `main` at that merge
   commit, note its sha before you publish:

   ```sh
   git switch main && git pull
   git rev-parse HEAD              # the commit you publish: note it
   flutter pub publish --dry-run   # expect "Package has 0 warnings."
   flutter pub publish
   ```

3. **Tag it.** The README sends users to the `vX.Y.Z` tag for the SQL file and
   the Edge Function that match their version, so 0.1.0 needs its tag, on
   the commit you published, not on whatever `main` is by then:

   ```sh
   git tag v0.1.0 <sha from step 2>
   git push origin v0.1.0
   ```

   Its Release run fails at `publish`, because 0.1.0 is already on pub.dev;
   that one red run is expected. `verify` and `ci` must pass. The `release`
   job, which needs `publish`, does not run either: create the 0.1.0 GitHub
   Release by hand, from the tag and the `## 0.1.0` section of `CHANGELOG.md`.

4. **Move the package to the verified publisher.** On
   `https://pub.dev/packages/supabase_app_check`, *Admin* tab, enter
   `devfrs.com` and click *Transfer to Publisher*. It needs an account that is
   an uploader of the package and an admin of `devfrs.com`, and it cannot be
   undone.

5. **Enable automated publishing.** On
   `https://pub.dev/packages/supabase_app_check/admin`, *Automated
   publishing*, *Enable publishing from GitHub Actions*: repository
   `Franklyn-R-Silva/supabase_app_check`, tag pattern `v{{version}}`. Tick
   *Require GitHub Actions environment* and enter `pub.dev`.

#### Every release after that

1. In one commit, set `version:` in `pubspec.yaml` and rename
   `## Unreleased` in `CHANGELOG.md` to the same version (`## 0.2.0`),
   crediting outside contributors. Merge it.
2. Tag the merged commit on `main` and push the tag:

   ```sh
   git switch main && git pull
   git tag v0.2.0
   git push origin v0.2.0
   ```

3. Watch the Release run in the Actions tab. If `verify` fails, the three
   versions disagree or the commit is not on `main`: fix them in a new commit,
   move the tag
   (`git push origin :v0.2.0 && git tag -f v0.2.0 && git push origin v0.2.0`)
   and it runs again.

Do not run `flutter pub publish` by hand once this is set up: the tag does it,
and a version already on pub.dev makes the workflow fail.

### Dependency updates

Dependabot opens PRs monthly for the GitHub Actions and for the pub
dependencies, each ecosystem grouped. Updates wait seven days after a release,
so a hijacked one is usually pulled before it reaches a PR; security fixes come
right away. They go through the same checks as anything else.

## How I use AI

- I use Claude Code to draft code, tests and docs.
- I read and review every diff myself and run the tests before merging. Each PR
  says where I checked it by hand, or that I didn't.
- Commits made with AI help keep their `Co-Authored-By: Claude` trailer, so it
  stays visible in the history.

## License

By contributing, you agree that your contributions will be licensed under the
project's [MIT License](LICENSE).
