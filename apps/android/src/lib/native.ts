/**
 * Native bridge helpers — thin wrappers around Capacitor plugins.
 * In a web-only dev environment these are no-ops.
 */

import { Capacitor, registerPlugin } from "@capacitor/core";

interface RuntimeServicePlugin {
  getAuthToken(): Promise<{ token?: string }>;
  updateTaskState(options: { active: boolean; paused: boolean }): Promise<{ ok: boolean }>;
}

// Native plugin implemented in RuntimeServicePlugin.kt (registered in MainActivity).
const RuntimeService = registerPlugin<RuntimeServicePlugin>("RuntimeService");

/** Fetch the per-launch runtime WebSocket auth token from the native RuntimeService plugin. */
export async function getRuntimeAuthToken(): Promise<string | null> {
  if (!Capacitor.isNativePlatform()) return null;
  try {
    const result = await RuntimeService.getAuthToken();
    return typeof result?.token === "string" && result.token ? result.token : null;
  } catch {
    return null;
  }
}

/** Update the persistent notification to reflect task state. */
export async function updateNotificationTaskState(active: boolean, paused: boolean) {
  if (!Capacitor.isNativePlatform()) return;
  try {
    // RuntimeServicePlugin is registered in MainActivity.kt
    (Capacitor as any).Plugins?.RuntimeService?.updateTaskState({ active, paused });
  } catch {
    // Plugin not available — non-fatal
  }
}
