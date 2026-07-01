"use client";

import { useState } from "react";

import InterfaceSelect from "../controls/InterfaceSelect";
import DurationInput from "../controls/DurationInput";
import CaptureFilter from "../controls/CaptureFilter";
import RunButton from "../controls/RunButton";

import { startLiveDetection } from "@/services/api";
import type { LiveDetectionRequest } from "@/types/detection";

export default function LiveDetection() {

    const [networkInterface, setNetworkInterface] = useState("");

    const [duration, setDuration] = useState(5);

    const [unit, setUnit] = useState("Minutes");

    const [captureFilter, setCaptureFilter] = useState("");

    const [loading, setLoading] = useState(false);

    async function runDetection() {

        if (!networkInterface) {
            alert("Please select a network interface.");
            return;
        }

        if (duration <= 0) {
            alert("Capture duration must be greater than zero.");
            return;
        }

        let seconds = duration;

        switch (unit) {
            case "Hours":
                seconds *= 3600;
                break;

            case "Minutes":
                seconds *= 60;
                break;

            default:
                break;
        }

        const payload: LiveDetectionRequest = {

            interface: networkInterface,

            duration: seconds,

            filter: captureFilter.trim()

        };

        console.log("Sending request:", payload);

        setLoading(true);

        try {

            const result = await startLiveDetection(payload);

            console.log("Backend Response:", result);

            alert(result.message);

        } catch (error) {

            console.error(error);

            alert("Unable to start live detection.");

        } finally {

            setLoading(false);

        }

    }

    return (

        <>

            <InterfaceSelect
                value={networkInterface}
                onChange={setNetworkInterface}
            />

            <DurationInput
                value={duration}
                unit={unit}
                onValueChange={setDuration}
                onUnitChange={setUnit}
            />

            <CaptureFilter
                value={captureFilter}
                onChange={setCaptureFilter}
            />

            <RunButton
                loading={loading}
                onClick={runDetection}
            />

        </>

    );

}