<?php
require __DIR__ . '/../src/bootstrap.php';
page_header('Home');
?>
<section class="hero">
  <h1>Cyber Incident Reporting Portal</h1>
  <p>Report phishing, malware, fraud and other cyber incidents. No account needed. You can stay anonymous.</p>
  <div class="cards">
    <a class="card" href="report.php"><h2>Report an incident</h2><p>Describe what happened and attach evidence.</p></a>
    <a class="card" href="status.php"><h2>Check status</h2><p>Use your tracking ID and private access code.</p></a>
    <a class="card" href="login.php"><h2>Staff login</h2><p>Security analysts and administrators.</p></a>
  </div>
</section>
<?php page_footer();
