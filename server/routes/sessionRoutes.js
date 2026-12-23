const {requireRole}=require("../middleware/auth");

const express = require("express");
const routes = express.Router();
const {
    getSessions,
    createSession,
    updateSession,
    deleteSession
} = require("../Controllers/sessionController");

// GET all sessions
routes.get("/", getSessions);

// POST add session
routes.post("/", requireRole("Admin"), createSession);

// PATCH update session
routes.patch("/:id", requireRole("Admin"), updateSession);

// DELETE session
routes.delete("/:id", requireRole("Admin"), deleteSession);

module.exports = routes;