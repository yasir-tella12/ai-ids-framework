"use client";

export type DetectionMode = "live" | "file" | "test";

interface SegmentProps {
  value: DetectionMode;
  onChange: (value: DetectionMode) => void;
}

const options: { label: string; value: DetectionMode }[] = [
  { label: "Live", value: "live" },
  { label: "File", value: "file" },
  { label: "Test", value: "test" },
];

export default function Segment({
  value,
  onChange,
}: SegmentProps) {
  return (
    <div className="segment">

      {options.map((option) => (
        <button
          key={option.value}
          className={`segment-btn ${
            value === option.value ? "active" : ""
          }`}
          onClick={() => onChange(option.value)}
        >
          {option.label}
        </button>
      ))}

    </div>
  );
}