import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import { Toaster } from "sonner";
import { AuthProvider } from "@/lib/auth-context";
import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: {
    default: "MCPGuard — Intelligent Security Gateway for MCP",
    template: "%s · MCPGuard",
  },
  description:
    "Research-oriented security gateway for the Model Context Protocol: live inspection, deny-overrides policy, tool permissions, approvals, audit evidence and labelled security lab.",
  applicationName: "MCPGuard",
  robots: { index: false, follow: false },
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`${geistSans.variable} ${geistMono.variable} h-full`}>
      <body className="min-h-full antialiased">
        <AuthProvider>
          {children}
          <Toaster
            theme="dark"
            position="bottom-right"
            closeButton
            toastOptions={{
              style: {
                background: "#0d1727",
                border: "1px solid rgba(148,163,184,0.18)",
                color: "#e7eefb",
              },
            }}
          />
        </AuthProvider>
      </body>
    </html>
  );
}
