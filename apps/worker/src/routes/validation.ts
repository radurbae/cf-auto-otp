import type { Context } from "hono";
import type { ZodError } from "zod";

export function formatZodError(error: ZodError | undefined): string {
  const issue = error?.issues[0];
  if (!issue) {
    return "Validation error";
  }
  const prefix = issue.path.length > 0 ? `${issue.path.join(".")}: ` : "";
  return `${prefix}${issue.message}`;
}

export function validationHook(
  result: { success: boolean; error?: ZodError },
  c: Context,
): Response | void {
  if (!result.success) {
    return c.json(
      { error: "VALIDATION_ERROR", message: formatZodError(result.error) },
      400,
    );
  }
}
