const {catalogBody}=require("../middleware/catalogValidation");
const {validObjectId,requirePermission}=require("../middleware/auth");

const express = require('express');
const routes = express.Router();
const {
    createComplaintType,
    getComplaintTypes,
    updateComplaintType,
    deleteComplaintType
} = require('../Controllers/complaintTypeController');

// CREATE
routes.post('/', requirePermission("catalog:manage"), catalogBody("complaintType","create"), createComplaintType);

// READ
routes.get('/', getComplaintTypes);

// UPDATE
routes.put('/:id', requirePermission("catalog:manage"), validObjectId("id"), catalogBody("complaintType","update"), updateComplaintType);

// DELETE
routes.delete('/:id', requirePermission("catalog:manage"), validObjectId("id"), deleteComplaintType);

module.exports = routes;