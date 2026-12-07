/**
 * Lazy dynamic loader for `@codewire/sdk`.
 *
 * Loading `@codewire/sdk` on demand keeps offline unit tests and custom
 * transport harnesses free of hard runtime imports while transparently using
 * `@codewire/sdk`'s `Sandbox` in production.
 */
import { CodewireSandboxError } from "./errors.ts";
import type { CodewireSandboxFactoryLike } from "./types.ts";

let cachedFactory: CodewireSandboxFactoryLike | null = null;

export async function loadDefaultSandboxFactory(): Promise<CodewireSandboxFactoryLike> {
  if (cachedFactory !== null) {
    return cachedFactory;
  }
  const specifier = "@codewire/sdk";
  let mod: unknown;
  try {
    mod = await import(specifier);
  } catch (error) {
    throw new CodewireSandboxError(
      "Could not load @codewire/sdk. Install @codewire/sdk or provide sandboxFactory in options.",
      "SDK_NOT_FOUND",
      { cause: error },
    );
  }
  const sandboxClass = (mod as { Sandbox?: unknown }).Sandbox;
  if (
    typeof sandboxClass !== "function" ||
    typeof (sandboxClass as { create?: unknown }).create !== "function"
  ) {
    throw new CodewireSandboxError(
      "@codewire/sdk did not export a Sandbox class with a static create() method",
      "SDK_INVALID",
    );
  }
  cachedFactory = sandboxClass as unknown as CodewireSandboxFactoryLike;
  return cachedFactory;
}
