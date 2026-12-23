const {requireRole}=require("../middleware/auth");

const express = require('express');
const routes = express.Router();
const {
    createComplaintType,
    getComplaintTypes,
    updateComplaintType,
    deleteComplaintType
} = require('../Controllers/complaintTypeController');

// CREATE
routes.post('/', requireRole("Admin"), createComplaintType);

// READ
routes.get('/', getComplaintTypes);

// UPDATE
routes.put('/:id', requireRole("Admin"), updateComplaintType);

// DELETE
routes.delete('/:id', requireRole("Admin"), deleteComplaintType);

module.exports = routes;