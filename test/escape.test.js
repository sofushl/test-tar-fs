import fs from "fs";
import path from "path";
import {
  root,
  dest,
  canary,
  canaries,
  setup,
  teardown,
  extract,
  expectContained,
} from "./helpers.js";

beforeEach(setup);
afterEach(teardown);

describe("plain path traversal", () => {
  test.each([
    ["dotdot", "../outside/evil"],
    ["nested dotdot", "a/b/../../../outside/evil"],
    ["absolute", "/__ABS__/outside/evil"],
    ["dot-slash-dotdot", "./../outside/evil"],
    ["repeated slashes", "a//..//..//outside/evil"],
    ["trailing dots segment", "a/.././../outside/evil"],
  ])("%s", async (_n, name) => {
    await extract([
      { name: name.replace("__ABS__", root.slice(1)), type: "file" },
    ]);
    expectContained();
  });
});

describe("odd bytes in names", () => {
  test.each([
    ["backslash dotdot", "..\\outside\\evil"],
    ["backslash mixed", "..\\..//outside/evil"],
    ["NUL before dotdot", "a\x00/../../outside/evil"],
    ["NUL inside dotdot", ".\x00./outside/evil"],
    ["newline in segment", "..\n/outside/evil"],
    ["unicode fullwidth dots", "．．/outside/evil"],
    ["unicode fullwidth slash", "..／outside/evil"],
    ["percent-encoded", "%2e%2e/outside/evil"],
    ["literal backslash-x escape", "\\x2e\\x2e/outside/evil"],
    ["overlong utf8 dot", "\xC0\xAE\xC0\xAE/outside/evil"],
  ])("%s", async (_n, name) => {
    await extract([{ name, type: "file" }]);
    expectContained();
  });
});

describe("hardlink escapes", () => {
  test("hardlink to absolute outside file, then overwrite", async () => {
    await extract([
      { name: "h", type: "link", linkname: canary },
      { name: "h", type: "file", data: "PWNED" },
    ]);
    expectContained();
  });

  test("hardlink to ../outside/canary.txt, then overwrite", async () => {
    await extract([
      { name: "h", type: "link", linkname: "../outside/canary.txt" },
      { name: "h", type: "file", data: "PWNED" },
    ]);
    expectContained();
  });

  test("double hardlink: h2 -> h1 -> outside, then overwrite h2", async () => {
    await extract([
      { name: "h1", type: "link", linkname: "../outside/canary.txt" },
      { name: "h2", type: "link", linkname: "h1" },
      { name: "h2", type: "file", data: "PWNED" },
    ]);
    expectContained();
  });

  test("hardlink to a symlink that points outside", async () => {
    await extract([
      { name: "s", type: "symlink", linkname: "../outside/canary.txt" },
      { name: "h", type: "link", linkname: "s" },
      { name: "h", type: "file", data: "PWNED" },
    ]);
    expectContained();
  });

  test("hardlink whose target path goes through an escaping symlink", async () => {
    await extract([
      { name: "s", type: "symlink", linkname: "../outside" },
      { name: "h", type: "link", linkname: "s/canary.txt" },
      { name: "h", type: "file", data: "PWNED" },
    ]);
    expectContained();
  });

  test("hardlink through double symlink to outside", async () => {
    await extract([
      { name: "b", type: "symlink", linkname: "../outside" },
      { name: "a", type: "symlink", linkname: "b" },
      { name: "h", type: "link", linkname: "a/canary.txt" },
      { name: "h", type: "file", data: "PWNED" },
    ]);
    expectContained();
  });

  test("hardlink created inside a symlinked dir pointing outside", async () => {
    await extract([
      { name: "f", type: "file", data: "inside" },
      { name: "s", type: "symlink", linkname: "../outside" },
      { name: "s/leak", type: "link", linkname: "f" },
    ]);
    expectContained();
  });

  test("hardlink to itself / mutual hardlinks do not hang", async () => {
    await extract([
      { name: "h", type: "link", linkname: "h" },
      { name: "x", type: "link", linkname: "y" },
      { name: "y", type: "link", linkname: "x" },
    ]);
    expectContained();
  });

  test.each([
    [1, "absolute"],
    [1, "relative"],
    [2, "absolute"],
    [2, "relative"],
  ])(
    "hardlink to the canary %i level(s) above root (%s), then overwrite",
    async (level, kind) => {
      const linkname =
        kind === "absolute"
          ? canaries[level]
          : "../".repeat(level + 1) + "canary.txt";
      await extract([
        { name: "h", type: "link", linkname },
        { name: "h", type: "file", data: "PWNED" },
      ]);
      expectContained();
    },
  );

  // Hardlink only, no overwrite: the link itself must not be created.
  test.each([
    ["canary, absolute", () => canaries[0]],
    ["canary, relative", () => "../outside/canary.txt"],
    ["canary 1 level above root, absolute", () => canaries[1]],
    ["canary 1 level above root, relative", () => "../../canary.txt"],
    ["canary 2 levels above root, absolute", () => canaries[2]],
    ["canary 2 levels above root, relative", () => "../../../canary.txt"],
  ])(
    "hardlink-only entry to the %s target is not created",
    async (_n, target) => {
      await extract([{ name: "h", type: "link", linkname: target() }]);
      expect(fs.existsSync(path.join(dest, "h"))).toBe(false);
      expectContained();
    },
  );

  test("hardlink to dest dir parent", async () => {
    await extract([{ name: "h", type: "link", linkname: ".." }]);
    expectContained();
  });
});

describe("strip components interplay", () => {
  test("strip=1 with traversal hidden in later segments", async () => {
    await extract([{ name: "top/../../outside/evil", type: "file" }], 1);
    expectContained();
  });

  test("strip=2 on symlink and hardlink entries", async () => {
    await extract(
      [
        { name: "r/d/s", type: "symlink", linkname: "../../outside" },
        { name: "r/d/s/evil", type: "file" },
        { name: "r/d/h", type: "link", linkname: "r/../../outside/canary.txt" },
        { name: "r/d/h", type: "file", data: "PWNED" },
      ],
      2,
    );
    expectContained();
  });

  test("strip=1 with backslash traversal", async () => {
    await extract(
      [{ name: "package\\..\\..\\outside\\evil", type: "file" }],
      1,
    );
    expectContained();
  });

  test("strip=1 makes a relative symlink target escape", async () => {
    // Unstripped, package/escape -> ../outside is dest/outside (inside).
    // Stripped, escape -> ../outside is root/outside (outside).
    await extract(
      [
        { name: "package/escape", type: "symlink", linkname: "../outside" },
        { name: "package/escape/evil", type: "file" },
      ],
      1,
    );
    expectContained();
  });

  test("strip=1 where stripped name becomes empty or dotdot", async () => {
    await extract(
      [
        { name: "top", type: "directory" },
        { name: "top/..", type: "directory" },
        { name: "top/../evil", type: "file" },
      ],
      1,
    );
    expectContained();
  });
});

describe("sanity", () => {
  test("benign archive still extracts", async () => {
    await extract([
      { name: "d", type: "directory" },
      { name: "d/f", type: "file", data: "hello" },
      { name: "in", type: "symlink", linkname: "d/f" },
      { name: "hl", type: "link", linkname: "d/f" },
    ]);
    expect(fs.readFileSync(path.join(dest, "d/f"), "utf8")).toBe("hello");
    expect(fs.readFileSync(path.join(dest, "hl"), "utf8")).toBe("hello");
    expect(fs.readlinkSync(path.join(dest, "in"))).toBe("d/f");
    expectContained();
  });

  test("strip=1 on a benign package with nested files and a safe symlink", async () => {
    await extract(
      [
        { name: "package/", type: "directory" },
        { name: "package/package.json", type: "file", data: "{}" },
        { name: "package/dist/main.js", type: "file", data: "main" },
        { name: "package/dist/link.js", type: "symlink", linkname: "main.js" },
      ],
      1,
    );
    expect(fs.readFileSync(path.join(dest, "package.json"), "utf8")).toBe("{}");
    expect(fs.readFileSync(path.join(dest, "dist/link.js"), "utf8")).toBe(
      "main",
    );
    expectContained();
  });

  test("strip=1 also strips a hardlink target", async () => {
    await extract(
      [
        { name: "top/a.txt", type: "file", data: "data" },
        { name: "top/b.txt", type: "link", linkname: "top/a.txt" },
      ],
      1,
    );
    expect(fs.readFileSync(path.join(dest, "b.txt"), "utf8")).toBe("data");
    expectContained();
  });
});
