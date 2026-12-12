import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import {
  RELEASE_PACKAGES,
  RELEASE_REPOSITORY,
  releaseDependencies,
  verifyReleaseIdentity,
} from "../../scripts/release-contract.mjs";
import {
  identity,
  signedGitFixture,
  specifications,
  withGitEnvironment,
} from "./fixtures.mjs";

test("the synthetic release identity tracks the package candidate version", async () => {
  const { version } = JSON.parse(
    await readFile(
      new URL("../../packages/agent-access/package.json", import.meta.url),
      "utf8",
    ),
  );
  assert.equal(identity.version, version);
  assert.equal(identity.tag, `v${version}`);
});

test("the reviewed release package order and exact dependency pins are fixed", () => {
  assert.equal(RELEASE_REPOSITORY, "pegma-dev/agent-access");
  assert.deepEqual(
    RELEASE_PACKAGES.map(({ name, directory }) => ({ name, directory })),
    specifications.map(({ name, directory }) => ({ name, directory })),
  );
  for (const specification of specifications) {
    assert.deepEqual(
      releaseDependencies(specification.directory, "0.3.0"),
      specification.dependencies,
    );
  }
  assert.throws(() => releaseDependencies("unknown", "0.3.0"));
  for (const version of [
    "v0.3.0",
    "0.3.0-rc.1",
    "01.1.0",
    "1.0",
    "1.0.0+build",
  ]) {
    assert.throws(() => releaseDependencies("agent-access", version));
  }
});

function verify(fixture, overrides = {}) {
  return verifyReleaseIdentity({
    root: fixture.root,
    tag: "v0.3.0",
    expectedCommit: fixture.commit,
    version: "0.3.0",
    ...overrides,
  });
}

test("an approved SSH signed annotated tag at the exact clean main commit verifies", async (t) => {
  const fixture = await signedGitFixture(t);
  const result = verify(fixture);
  assert.deepEqual(result, {
    repository: "pegma-dev/agent-access",
    tag: "v0.3.0",
    commit: fixture.commit,
    version: "0.3.0",
  });
  assert.ok(Object.isFrozen(result));
});

test("release identity rejects a wrong tag, version, or event commit", async (t) => {
  const fixture = await signedGitFixture(t);
  for (const overrides of [
    { tag: "v0.4.0" },
    { version: "0.3.0-rc.1" },
    { expectedCommit: "0".repeat(40) },
    { expectedCommit: fixture.commit.toUpperCase() },
    { expectedCommit: "HEAD" },
  ]) {
    assert.throws(() => verify(fixture, overrides));
  }
});

test("a lightweight tag cannot satisfy the signed annotated release contract", async (t) => {
  const fixture = await signedGitFixture(t);
  fixture.git("tag", "-d", "v0.3.0");
  fixture.git("tag", "v0.3.0");
  assert.throws(() => verify(fixture), /annotated tag object/u);
});

test("an unsigned annotated tag cannot satisfy the release contract", async (t) => {
  const fixture = await signedGitFixture(t);
  fixture.git("tag", "-d", "v0.3.0");
  fixture.git("tag", "-a", "v0.3.0", "-m", "Unsigned fixture");
  assert.throws(() => verify(fixture), /signature/u);
});

test("a cryptographic signature from an unapproved signer is rejected", async (t) => {
  const fixture = await signedGitFixture(t);
  await writeFile(fixture.allowedSigners, "");
  assert.throws(() => verify(fixture), /signature/u);
});

async function signerConfig(path, allowedSigners) {
  await writeFile(
    path,
    `[gpg "ssh"]\n\tallowedSignersFile = ${JSON.stringify(allowedSigners.replaceAll("\\", "/"))}\n`,
  );
}

function injectedSignerEnvironments(allowedSigners, config) {
  const parameter = `gpg.ssh.allowedSignersFile=${allowedSigners}`;
  const environments = [
    {
      name: "indexed command config",
      env: {
        GIT_CONFIG_COUNT: "1",
        GIT_CONFIG_KEY_0: "gpg.ssh.allowedSignersFile",
        GIT_CONFIG_VALUE_0: allowedSigners,
      },
    },
    {
      name: "serialized command config",
      env: {
        GIT_CONFIG_PARAMETERS: `'${parameter.replaceAll("'", "'\\''")}'`,
      },
    },
    {
      name: "direct config path",
      env: { GIT_CONFIG: config },
    },
  ];
  return environments.flatMap((entry) =>
    process.platform === "win32"
      ? [
          entry,
          {
            name: `${entry.name} with Windows environment casing`,
            env: Object.fromEntries(
              Object.entries(entry.env).map(([key, value]) => [
                key.toLowerCase(),
                value,
              ]),
            ),
          },
        ]
      : [entry],
  );
}

test("inherited Git config cannot approve a signer rejected by local policy", async (t) => {
  const fixture = await signedGitFixture(t);
  const alternateSigners = join(
    fixture.directory,
    "environment-allowed-signers",
  );
  const alternateConfig = join(fixture.directory, "environment-gitconfig");
  await writeFile(
    alternateSigners,
    await readFile(fixture.allowedSigners, "utf8"),
  );
  await signerConfig(alternateConfig, alternateSigners);
  await writeFile(fixture.allowedSigners, "");
  for (const injection of injectedSignerEnvironments(
    alternateSigners,
    alternateConfig,
  )) {
    withGitEnvironment({ ...fixture.env, ...injection.env }, () => {
      assert.throws(() => verify(fixture), /signature/u, injection.name);
    });
  }
});

test("inherited Git config cannot replace an approved local signer policy", async (t) => {
  const fixture = await signedGitFixture(t);
  const alternateSigners = join(fixture.directory, "environment-empty-signers");
  const alternateConfig = join(fixture.directory, "environment-gitconfig");
  await writeFile(alternateSigners, "");
  await signerConfig(alternateConfig, alternateSigners);
  for (const injection of injectedSignerEnvironments(
    alternateSigners,
    alternateConfig,
  )) {
    withGitEnvironment({ ...fixture.env, ...injection.env }, () => {
      assert.equal(verify(fixture).commit, fixture.commit, injection.name);
    });
  }
});

test("trusted global signer configuration remains available to verification", async (t) => {
  const fixture = await signedGitFixture(t);
  const globalConfig = join(fixture.directory, "trusted-global-gitconfig");
  await signerConfig(globalConfig, fixture.allowedSigners);
  fixture.git("config", "--unset", "gpg.ssh.allowedSignersFile");
  withGitEnvironment({ ...fixture.env, GIT_CONFIG_GLOBAL: globalConfig }, () =>
    assert.equal(verify(fixture).commit, fixture.commit),
  );
});

test("a tag object changed after signing fails cryptographic verification", async (t) => {
  const fixture = await signedGitFixture(t);
  const signed = fixture.git("cat-file", "tag", "refs/tags/v0.3.0");
  assert.ok(signed.includes("Synthetic signed release"));
  const changed = join(fixture.directory, "modified-tag-object");
  await writeFile(
    changed,
    `${signed.replace("Synthetic signed release", "Unreviewed tag message")}\n`,
  );
  const object = fixture.git("hash-object", "-t", "tag", "-w", changed);
  fixture.git("update-ref", "refs/tags/v0.3.0", object);
  assert.throws(() => verify(fixture), /signature/u);
});

test("a tag targeting an older commit is rejected even when HEAD matches the event", async (t) => {
  const fixture = await signedGitFixture(t);
  await writeFile(
    join(fixture.root, "README.md"),
    "Synthetic second commit.\n",
  );
  fixture.git("add", "README.md");
  fixture.git("commit", "-m", "Advance fixture main");
  const commit = fixture.git("rev-parse", "HEAD");
  fixture.git("update-ref", "refs/remotes/origin/main", commit);
  assert.throws(
    () => verify(fixture, { expectedCommit: commit }),
    /must match/u,
  );
});

test("tracked modifications and untracked files each block release preparation", async (t) => {
  const fixture = await signedGitFixture(t);
  await writeFile(join(fixture.root, "README.md"), "Unreviewed source edit.\n");
  assert.throws(() => verify(fixture), /clean checkout/u);
  fixture.git("restore", "README.md");
  await writeFile(join(fixture.root, "untracked.txt"), "Unreviewed file.\n");
  assert.throws(() => verify(fixture), /clean checkout/u);
});

test("a signed clean commit outside origin/main is rejected", async (t) => {
  const fixture = await signedGitFixture(t);
  fixture.git("checkout", "--orphan", "unrelated");
  fixture.git("commit", "-m", "Unrelated synthetic main");
  const unrelated = fixture.git("rev-parse", "HEAD");
  fixture.git("update-ref", "refs/remotes/origin/main", unrelated);
  fixture.git("checkout", "--detach", fixture.commit);
  assert.throws(() => verify(fixture), /contained in origin\/main/u);
});

test("a shallow checkout is rejected before tag ancestry can be trusted", async (t) => {
  const fixture = await signedGitFixture(t);
  await writeFile(join(fixture.root, ".git", "shallow"), `${fixture.commit}\n`);
  assert.throws(() => verify(fixture), /complete Git ancestry/u);
});

test("a different remote or a package subdirectory cannot supply release identity", async (t) => {
  const fixture = await signedGitFixture(t);
  fixture.git(
    "remote",
    "set-url",
    "origin",
    "https://github.com/other/agent-access.git",
  );
  assert.throws(() => verify(fixture), /reviewed source repository/u);
  fixture.git(
    "remote",
    "set-url",
    "origin",
    "https://github.com/pegma-dev/agent-access.git",
  );
  assert.throws(
    () => verify(fixture, { root: join(fixture.root, ".git") }),
    /checkout root/u,
  );
});
