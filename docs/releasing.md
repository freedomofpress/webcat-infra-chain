# Releasing

When creating a new release, we want a discrete version bump, with a signed tag pointing to it,
and a Github release objection summarizing the changes and pointing to relevant artifacts, if any.

In order to honor branch restrictions requiring changes to `main` through PRs,
we prepare the release changeset in a PR, then after merge push a signed tag,
and create the Github release object from that.

## Why tag after merge

GitHub's merge methods don't preserve a pre-made tag's target:

| Method           | Release commit on `main`         | Tag made before merge         |
|------------------|----------------------------------|-------------------------------|
| Rebase and merge | always rewritten (new SHA)       | points off `main`             |
| Squash           | new commit                       | points off `main`             |
| Merge commit     | preserved, as second parent      | reachable, but not the tip    |

The maintainer's signature lives on the tag. A tag signs a commit hash, which
pins the full tree and history, so it doesn't matter that GitHub signs the
merged commit itself.

## Steps

```sh
v=X.Y.Z

# 1. On a release branch: rename `# Unreleased` in CHANGELOG.md to
#    `# Version $V (YYYY-MM-DD)` and add a summary.

# 2. Bump versions and commit. No tag yet.
cargo release "$v" --no-tag --execute

# 3. Open a PR, get review, merge it (any method).

# 4. Check out the exact commit that landed on main.
git fetch origin
git switch --detach <merged-sha>

# 5. Create the signed tag (`sign-tag = true`), then verify it.
cargo release tag --execute
git verify-tag "v$v"

# 6. Push the tag. This triggers the container workflow.
git push origin "v$v"
```

Hypothetically we could automate the Github release object creation like so:


```
# 7. Publish the GitHub release. `--verify-tag` refuses to create a tag
#    server-side if the signed one isn't there.
gh release create "v$v" --verify-tag --title "v$v" --notes-file <(
  awk -v h="# Version $V " 'index($0,h)==1{f=1;next} /^# /{if(f)exit} f' CHANGELOG.md
)
```

but I haven't actually done that yet, and creating from the web UI isn't terribly onerous.
