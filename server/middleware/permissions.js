// Only the two existing account types are active. New roles must have a
// verified account model and object-level scope before they can receive grants.
const grants=Object.freeze({
  Student:Object.freeze(['complaint:read-own','complaint:create-own','profile:update-own','session:student','forum:read','forum:write-own']),
  Admin:Object.freeze(['complaint:read-all','complaint:update','complaint:delete','student:list','catalog:manage','forum:read','forum:moderate','audit:read','session:admin'])
});
function hasPermission(role,permission){
  return typeof role==='string'&&Object.hasOwn(grants,role)&&grants[role].includes(permission);
}
function rolesFor(permission){
  if(!Object.values(grants).some(permissions=>permissions.includes(permission)))throw new Error('Unknown permission in route definition');
  return Object.keys(grants).filter(role=>hasPermission(role,permission));
}
module.exports={hasPermission,rolesFor};
