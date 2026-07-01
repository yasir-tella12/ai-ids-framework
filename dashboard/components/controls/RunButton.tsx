"use client";

interface Props{

    loading:boolean;

    onClick:()=>void;

}

export default function RunButton({

    loading,

    onClick

}:Props){

    return(

        <button

            className="run-btn"

            disabled={loading}

            onClick={onClick}

        >

            {

                loading

                ?

                "Running Detection..."

                :

                "Run Detection"

            }

        </button>

    );

}