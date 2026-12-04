# Releasing

Releases go to pub.dev from a tag. Pushing `vX.Y.Z` runs
[`release.yaml`](.github/workflows/release.yaml): it checks that the tag, the
`version:` in `pubspec.yaml` and the top released section of `CHANGELOG.md`
name the same version, runs all of CI on the tagged commit, then publishes
through pub.dev's automated publishing (a short-lived GitHub OIDC token, no
stored secret).

## One-time setup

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
   that one red run is expected. `verify` and `ci` must pass.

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

## Every release after that

1. In one commit, set `version:` in `pubspec.yaml` and rename
   `## Unreleased` in `CHANGELOG.md` to the same version (`## 0.2.0`). Merge
   it.
2. Tag the merged commit and push the tag:

   ```sh
   git switch main && git pull
   git tag v0.2.0
   git push origin v0.2.0
   ```

3. Watch the Release run in the Actions tab. If `verify` fails, the three
   versions disagree: fix them in a new commit, move the tag
   (`git push origin :v0.2.0 && git tag -f v0.2.0 && git push origin v0.2.0`)
   and it runs again.

Do not run `flutter pub publish` by hand once this is set up: the tag does it,
and a version already on pub.dev makes the workflow fail.
