// detection.ts
export interface LiveDetectionRequest {

    interface: string;

    duration: number;

    filter: string;

}

export interface DetectionResponse {

    success: boolean;

    message: string;

    run_id?: string;

}
export interface DetectionResult {

    running: boolean;

    mode: "live" | "file" | "test";

    progress: number;

    stage: string;

    totalFlows: number;

    alerts: number;

    confidence: number;

    falsePositiveRate: number;

}