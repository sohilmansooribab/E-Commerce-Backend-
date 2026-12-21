/**
 * @file server.js
 * @description Application entry point.
 * Connects to MongoDB then starts the HTTP server.
 * All process-level error handlers live here, NOT in app.js.
 */

require("dotenv").config();
const app = require("./src/app");
const connectDB = require("./src/config/db");

const PORT = process.env.PORT || 5000;

const startServer = async () => {
  try {
    await connectDB();

    const server = app.listen(PORT, () => {
      console.log(`🚀 Server running on port ${PORT} [${process.env.NODE_ENV || "development"}]`);
      console.log(`📡 Health check: http://localhost:${PORT}/health`);
    });

    // ── Graceful shutdown ───────────────────────────────────────────────────
    const gracefulShutdown = (signal) => {
      console.log(`\n🛑 Received ${signal}. Shutting down gracefully...`);
      server.close(() => {
        console.log("✅ HTTP server closed.");
        process.exit(0);
      });
    };

    process.on("SIGTERM", () => gracefulShutdown("SIGTERM"));
    process.on("SIGINT", () => gracefulShutdown("SIGINT"));

    // ── Unhandled promise rejections ────────────────────────────────────────
    process.on("unhandledRejection", (reason, promise) => {
      console.error("🔴 Unhandled Rejection at:", promise, "reason:", reason);
      server.close(() => process.exit(1));
    });

    // ── Uncaught exceptions ──────────────────────────────────────────────────
    process.on("uncaughtException", (err) => {
      console.error("🔴 Uncaught Exception:", err.message);
      process.exit(1);
    });
  } catch (error) {
    console.error("❌ Failed to start server:", error.message);
    process.exit(1);
  }
};

startServer();
