import type { Env } from "../env.js";
import { cleanupExpired } from "../services/storage.js";

export async function handleScheduled(
  _event: ScheduledController | ScheduledEvent,
  env: Env,
  _ctx: ExecutionContext,
): Promise<void> {
  await cleanupExpired(env.DB);
}
