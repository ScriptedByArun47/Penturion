import { apiRequest } from "./client";
import type { UserSettings } from "../types";

export const USE_MOCK = import.meta.env.VITE_USE_MOCK === "true";

let mockSettings: UserSettings = {
  appearance: "dark",
  requests_per_second: 10,
  http_timeout_seconds: 30,
  retries: 2,
};

export async function getUserSettings(): Promise<UserSettings> {
  if (USE_MOCK) return { ...mockSettings };
  return apiRequest<UserSettings>("/settings");
}

export async function updateUserSettings(
  input: Partial<UserSettings>,
): Promise<UserSettings> {
  if (USE_MOCK) {
    mockSettings = { ...mockSettings, ...input };
    return { ...mockSettings };
  }
  return apiRequest<UserSettings>("/settings", {
    method: "PUT",
    json: input,
  });
}
