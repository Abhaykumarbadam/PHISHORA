(function () {
  var host = document.querySelector("app-root");
  if (!host) return;
  host.innerHTML = [
    '<header><img src="/static/img1.svg" alt="Crest"><nav>',
    '<a href="/undergraduate">Undergraduate</a><a href="/graduate">Graduate</a>',
    '<a href="/faculty">Faculty Directory</a><a href="/research">Research Centers</a>',
    '<a href="/admissions">Admissions</a><a href="/campus-life">Campus Life</a>',
    '</nav></header><main><h1>Westbridge Institute of Technology</h1>',
    '<p>Explore academic degree programs, open courseware, and departmental seminars.</p>',
    '<img src="/static/img2.svg" alt="Library"><img src="/static/img3.svg" alt="Lab">',
    '<a href="https://youtube.com/westbridge">YouTube</a>',
    '<a href="https://linkedin.com/school/westbridge">LinkedIn</a>',
    '<a href="https://facebook.com/westbridge">Facebook</a>',
    '</main><footer><p>Copyright 2026 Westbridge Institute. All rights reserved.</p></footer>'
  ].join('');
})();
