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

1. **Publish the first version by hand.** In one commit, set `version: 0.1.0`
   in `pubspec.yaml` and rename `## Unreleased` in `CHANGELOG.md` to
   `## 0.1.0`. Merge it, then from a clean checkout of `main`:

   ```sh
   flutter pub publish --dry-run   # expect "Package has 0 warnings."
   flutter pub publish
   ```

   A `v0.1.0` tag is optional. If you push one, its Release run fails at
   `publish`, because 0.1.0 is already on pub.dev; that one red run is
   expected.

2. **Enable automated publishing.**
   - On pub.dev, open `https://pub.dev/packages/supabase_app_check/admin`,
     *Automated publishing*, *Enable publishing from GitHub Actions*:
     repository `Franklyn-R-Silva/supabase_app_check`, tag pattern
     `v{{version}}`. Tick *Require GitHub Actions environment* and enter
     `pub.dev`.
   - On GitHub, *Settings > Environments > New environment* `pub.dev`. Under
     *Deployment branches and tags*, choose *Selected branches and tags* and
     add a **tag** rule `v*`, so only a run on a version tag can use it.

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
