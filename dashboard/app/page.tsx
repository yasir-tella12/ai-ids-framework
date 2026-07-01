// page.tsx
import DetectionControl from "@/components/DetectionControl";
import DetectionProgress from "@/components/DetectionProgress";
import KPICards from "@/components/KPICards";
import EvaluationChart from "@/components/EvaluationChart";
import DetectionTable from "@/components/DetectionTable";
import AttackCard from "@/components/AttackCard";
import DetectionTerminal from "@/components/DetectionTerminal";

export default function DashboardPage() {
    return (

        <div className="dashboard-page">

            {/* =========================
                Top Section
            ========================== */}

            <section className="top-grid">

    {/* Left */}
    <div className="card detection-control-card">

        <DetectionControl />

    </div>

    {/* Center */}
    <div className="card active-overview">

        <DetectionProgress />

        <DetectionTerminal />

    </div>

    {/* Right */}
    <div className="card attack-overview">

        <AttackCard />

    </div>

</section>

            {/* KPI Cards */}

            <section className="kpi-grid">

                <KPICards />

            </section>

            {/* Evaluation Charts */}

            <section className="chart-grid">

                <EvaluationChart />

            </section>

            {/* Detection Analysis */}

            <section className="table-grid">

                <DetectionTable />

            </section>

        </div>

    );
}