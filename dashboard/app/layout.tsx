// layou.tsx
import type { Metadata } from "next";
import "./globals.css";

import Sidebar from "@/components/Sidebar";
import Navbar from "@/components/Navbar";

export const metadata: Metadata = {
  title: "AI.IDS",
  description: "AI-Assisted Intrusion Detection System",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>
        <div className="dashboard">
          {/* Sidebar */}
          <Sidebar />

          {/* Main Content */}
          <main className="main">
            <Navbar />

            {children}
          </main>
        </div>
      </body>
    </html>
  );
}