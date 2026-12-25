const {catalogBody}=require("../middleware/catalogValidation");
const {validObjectId,requirePermission}=require("../middleware/auth");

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
routes.post("/", requirePermission("catalog:manage"), catalogBody("session","create"), createSession);

// PATCH update session
routes.patch("/:id", requirePermission("catalog:manage"), validObjectId("id"), catalogBody("session","update"), updateSession);

// DELETE session
routes.delete("/:id", requirePermission("catalog:manage"), validObjectId("id"), deleteSession);

module.exports = routes;