// api.ts
import { ENDPOINTS } from "./endpoints";
import {
    LiveDetectionRequest,
    DetectionResponse,
} from "@/types/detection";

export async function startLiveDetection(
    payload: LiveDetectionRequest
): Promise<DetectionResponse> {

    const response = await fetch(ENDPOINTS.LIVE_DETECTION, {

        method: "POST",

        headers: {
            "Content-Type": "application/json",
        },

        body: JSON.stringify(payload),

    });

    if (!response.ok) {

        throw new Error("Backend request failed.");

    }

    return await response.json();

}
export interface DetectionResult {
    time: string;
    source_ip: string;
    destination_ip: string;
    prediction: string;
    confidence: number;
    severity: string;
}

export async function getDetectionResults() {

    const response = await fetch("http://127.0.0.1:8000/detect/results");

    return await response.json();

}
export interface DetectionLog {
    time: string;
    source_ip: string;
    destination_ip: string;
    prediction: string;
    confidence: number;
    severity: string;
}

export async function getDetectionLogs(): Promise<DetectionLog[]> {

    const response = await fetch("http://127.0.0.1:8000/detect/logs");

    if (!response.ok) {
        throw new Error("Unable to fetch detection logs.");
    }

    const data = await response.json();

    return data.logs;
}