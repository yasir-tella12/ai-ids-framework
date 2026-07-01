"use client";

interface Props{

    value:number;

    unit:string;

    onValueChange:(value:number)=>void;

    onUnitChange:(unit:string)=>void;

}

export default function DurationInput({

    value,

    unit,

    onValueChange,

    onUnitChange

}:Props){

    return(

        <div className="form-group">

            <label>Capture Duration</label>

            <div className="duration-row">

                <input

                    type="number"

                    className="input"

                    min={1}

                    value={value}

                    onChange={(e)=>onValueChange(Number(e.target.value))}

                />

                <select

                    className="input"

                    value={unit}

                    onChange={(e)=>onUnitChange(e.target.value)}

                >

                    <option>Seconds</option>

                    <option>Minutes</option>

                    <option>Hours</option>

                </select>

            </div>

        </div>

    );

}