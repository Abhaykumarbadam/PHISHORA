(function () {
  var root = document.getElementById("root");
  if (!root) return;
  root.innerHTML = [
    '<header><img src="/static/img1.svg" alt="Logo"><nav>',
    '<a href="/platform">Platform</a><a href="/solutions">Solutions</a>',
    '<a href="/pricing">Pricing</a><a href="/docs">Docs</a><a href="/blog">Blog</a>',
    '</nav></header>',
    '<main><h1>Meridian Cloud Observability</h1>',
    '<p>Real-time distributed tracing, OpenTelemetry metrics, and log search for engineering teams.</p>',
    '<img src="/static/img2.svg" alt="Dashboard"><img src="/static/img3.svg" alt="Architecture">',
    '<a href="/customers">Case Studies</a><a href="/status">System Status</a>',
    '<a href="https://github.com/meridian-obs">GitHub</a>',
    '<a href="https://linkedin.com/company/meridian-obs">LinkedIn</a>',
    '<a href="https://twitter.com/meridian_obs">Twitter</a>',
    '</main><footer><a href="/privacy">Privacy</a><a href="/terms">Terms</a>',
    '<p>Copyright 2026 Meridian Cloud Labs Inc.</p></footer>'
  ].join('');
})();
