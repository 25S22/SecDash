/* Applies the saved look before the page paints, so there is no flash. (A separate file because the page's security policy allows no inline scripts.) Theme: dark by default, light only when chosen with the sun/moon button. Colour scheme: violet by default, or one of the names below. Anything else (including the colour themes of older versions) falls back to the defaults. */
(function () {
  var t = "dark", a = "violet", names = ["violet", "plum", "graphite", "ember", "jade", "rose"];
  try {
    if (localStorage.getItem("sd_theme") === "light") t = "light";
    var s = localStorage.getItem("sd_accent"); if (names.indexOf(s) >= 0) a = s;
  } catch (e) { /* storage blocked: keep the defaults */ }
  var r = document.documentElement;
  r.setAttribute("data-theme", t);
  r.setAttribute("data-accent", a);
  var m = document.querySelector('meta[name="theme-color"]');
  if (m && t === "light") m.setAttribute("content", "#f5f4f9");
})();
