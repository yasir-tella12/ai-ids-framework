"use client";

interface Props{

    value:string;

    onChange:(value:string)=>void;

}

export default function CaptureFilter({

    value,

    onChange

}:Props){

    return(

        <div className="form-group">

            <label>

                Capture Filter

                <span className="optional">

                    (Optional)

                </span>

            </label>

            <input

                className="input"

                placeholder="Example: tcp or port 80"

                value={value}

                onChange={(e)=>onChange(e.target.value)}

            />

        </div>

    );

}