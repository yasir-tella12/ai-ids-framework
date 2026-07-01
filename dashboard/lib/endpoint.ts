const BASE = "http://127.0.0.1:8000";

export const ENDPOINTS = {
  STATUS:          `${BASE}/status`,
  DETECT_STATUS:   `${BASE}/detect/status`,
  DETECT_LOGS:     `${BASE}/detect/logs`,
  DETECT_RESULTS:  `${BASE}/detect/results`,
  LIVE_DETECTION:  `${BASE}/detect/live`,
  TEST_DETECTION:  `${BASE}/detect/test`,
  FILE_DETECTION:  `${BASE}/detect/file`,
  CHARTS:          `${BASE}/charts`,
  PLOTS_BASE:      `${BASE}/plots`,
} as const;