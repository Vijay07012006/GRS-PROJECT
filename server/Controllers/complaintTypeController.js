const ComplaintType = require('../model/ComplaintType');

// CREATE ✅
const createComplaintType = async (req, res) => {
  try {
   const { name, description } = req.body;
   
   if (!name) {
      return res.status(400).json({ msg: "Name is required" });
    }

    const existing = await ComplaintType.findOne({ name });
    if (existing) {
      return res.status(400).json({ msg: "Complaint type already exists" });
    }

   
   
   const newType = await ComplaintType.create({ name, description: description || "" });
    res.status(201).json({ msg: "Complaint type created", data: newType });

  } catch (err) {
    console.warn("Operation failed");
    res.status(500).json({ msg: "Server error" });
  }
};

// READ ✅
const getComplaintTypes = async (req, res) => {
  try {
    const types = await ComplaintType.find({});
    res.status(200).json({ msg: "Complaint types fetched", data: types });
  } catch (err) {
    console.warn("Operation failed");
    res.status(500).json({ msg: "Server error" });
  }
};

// UPDATE ✅
const updateComplaintType = async (req, res) => {
  try {
    const updated = await ComplaintType.findByIdAndUpdate(
      req.params.id, Object.fromEntries(['name', 'description', 'isActive'].filter(key=>typeof req.body?.[key]===(key==="isActive"?"boolean":"string")).map(key=>[key,req.body[key]])), {returnDocument:"after",runValidators:true}
    );
    if(!updated)return res.status(404).json({msg:"Complaint type not found"});
    res.json({ msg: "Complaint type updated", data: updated });
  } catch (err) {
    console.warn("Operation failed");
    res.status(500).json({ msg: "Complaint type not updated" });
  }
};

// DELETE ✅
const deleteComplaintType = async (req, res) => {
  try {
    if(!await ComplaintType.findByIdAndDelete(req.params.id))return res.status(404).json({msg:"Complaint type not found"});
    res.json({ msg: "Complaint type deleted" });
  } catch (err) {
    console.warn("Operation failed");
    res.status(500).json({ msg: "Complaint type not deleted" });
  }
};

module.exports = {
  createComplaintType,
  getComplaintTypes,
  updateComplaintType,
  deleteComplaintType
};