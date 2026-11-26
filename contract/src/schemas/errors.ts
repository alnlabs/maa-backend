import { z } from "zod";

/** Standard error shape from RPCs / edge functions (plan §21). */
export const AppErrorSchema = z.object({
  code: z.string(),
  message_key: z.string(),
  retryable: z.boolean().default(false),
  details: z.unknown().optional(),
  request_id: z.string().optional(),
});

export type AppError = z.infer<typeof AppErrorSchema>;

export type ErrorClass =
  | "offline"
  | "timeout"
  | "unauthenticated"
  | "forbidden"
  | "not_found"
  | "validation"
  | "conflict"
  | "rate_limited"
  | "server"
  | "contract"
  | "tenant_state"
  | "app_too_old";

const CODE_TO_CLASS: Record<string, ErrorClass> = {
  "42501": "forbidden",
  PGRST301: "unauthenticated",
  "401": "unauthenticated",
  "403": "forbidden",
  "404": "not_found",
  "409": "conflict",
  "422": "validation",
  "429": "rate_limited",
};

export function classifyError(code?: string | null): ErrorClass {
  if (!code) return "server";
  if (CODE_TO_CLASS[code]) return CODE_TO_CLASS[code];
  if (code === "P0002") return "not_found";
  if (code.startsWith("22") || code === "P0001") return "validation";
  if (code.startsWith("23") || code === "40001") return "conflict";
  return "server";
}

export function toAppError(input: {
  code?: string;
  message?: string;
  message_key?: string;
  retryable?: boolean;
  details?: unknown;
  request_id?: string;
}): AppError {
  const code = input.code || "server";
  return {
    code,
    message_key: input.message_key || mapMessageKey(code),
    retryable: input.retryable ?? ["timeout", "server", "offline"].includes(classifyError(code)),
    details: input.details ?? (input.message ? { message: input.message } : undefined),
    request_id: input.request_id,
  };
}

function mapMessageKey(code: string): string {
  switch (classifyError(code)) {
    case "offline":
      return "error_offline";
    case "timeout":
      return "error_timeout";
    case "unauthenticated":
      return "error_sign_in_again";
    case "forbidden":
      return "error_no_access";
    case "not_found":
      return "error_not_found";
    case "validation":
      return "error_validation";
    case "conflict":
      return "error_conflict";
    case "rate_limited":
      return "error_rate_limited";
    default:
      return "error_server";
  }
}

/** Map a Supabase / fetch failure into AppError. Never show raw server text. */
export function fromUnknownError(err: unknown, requestId?: string): AppError {
  if (!err) return toAppError({ code: "server", request_id: requestId });

  if (typeof err === "object" && err !== null) {
    const anyErr = err as Record<string, unknown>;
    if (typeof anyErr.message_key === "string") {
      return AppErrorSchema.parse({
        code: String(anyErr.code || "server"),
        message_key: anyErr.message_key,
        retryable: Boolean(anyErr.retryable),
        details: anyErr.details,
        request_id: anyErr.request_id || requestId,
      });
    }
    const code = String(anyErr.code || anyErr.status || "server");
    return toAppError({
      code,
      message: typeof anyErr.message === "string" ? anyErr.message : undefined,
      request_id: requestId,
    });
  }

  return toAppError({ code: "server", message: String(err), request_id: requestId });
}
