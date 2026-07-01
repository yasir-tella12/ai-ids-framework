"use client";

interface Props {
    value: string;
    onChange: (value: string) => void;
}

export default function InterfaceSelect({
    value,
    onChange,
}: Props) {

    return (

        <div className="form-group">

            <label>Network Interface</label>

            <select
                value={value}
                onChange={(e)=>onChange(e.target.value)}
                className="input"
            >

                <option value="">Select Interface</option>

                <option value="Wi-Fi">Wi-Fi</option>

                <option value="Ethernet">Ethernet</option>

            </select>

        </div>

    );

}