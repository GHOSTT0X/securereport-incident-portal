<?php
// FR-01..FR-09, FR-11: public incident report form. DB account: sr_public.
require __DIR__ . '/../src/bootstrap.php';

const REPORT_RATE_MAX    = 5;     // max submissions per IP...
const REPORT_RATE_WINDOW = 600;   // ...per 10 minutes

$data = [];
$errors = [];
$uploadErrors = [];
$result = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {   // CSRF already verified in bootstrap
    $db = db_public();

    if (!rate_limit_allow($db, 'report', REPORT_RATE_MAX, REPORT_RATE_WINDOW)) {
        http_response_code(429);
        $errors['_form'] = 'Too many reports from your network. Please wait a few minutes and try again.';
    } else {
        [$data, $errors] = validate_report($_POST);
        [$files, $uploadErrors] = validate_uploads($_FILES['evidence'] ?? null);

        if (!$errors && !$uploadErrors) {
            // Tracking number from a SEQUENCE, read BEFORE the insert, so the
            // report is written by ONE INSERT (sr_public has no UPDATE right).
            $num = (int)$db->query('SELECT NEXT VALUE FOR report_seq')->fetchColumn();
            $trackingId = sprintf('INC-%s-%06d', date('Y'), $num);
            $accessCode = random_access_code();          // shown once, stored only as a hash

            $moved = [];
            $db->beginTransaction();
            try {
                $st = $db->prepare('INSERT INTO reports
                    (tracking_id, access_code_hash, incident_type, title, description, incident_at,
                     affected_system, severity, contact_name, contact_email, contact_phone)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
                $st->execute([
                    $trackingId, hash_password(normalize_access_code($accessCode)),
                    $data['incident_type'], $data['title'], $data['description'], $data['incident_at_db'],
                    $data['affected_system'], $data['severity'],
                    nullable($data['contact_name']), nullable($data['contact_email']), nullable($data['contact_phone']),
                ]);
                // status, created_at, updated_at: DB defaults ('New', NOW()) - FR-08
                $reportId = (int)$db->lastInsertId();

                $ev = $db->prepare('INSERT INTO evidence (report_id, original_name, stored_name, mime, size)
                                    VALUES (?, ?, ?, ?, ?)');
                foreach ($files as $f) {
                    $stored = store_upload($f);
                    $moved[] = $stored;
                    $ev->execute([$reportId, $f['original'], $stored, $f['mime'], $f['size']]);
                }
                $db->commit();
            } catch (Throwable $ex) {
                $db->rollBack();
                foreach ($moved as $s) {            // don't leave orphan files
                    @unlink(upload_dir() . '/' . $s);
                }
                throw $ex;                           // generic error page + log
            }
            // Rendered directly (no redirect) so the code is never stored anywhere.
            $result = ['tracking' => $trackingId, 'code' => $accessCode, 'type' => $data['incident_type']];
        }
    }
}

page_header('Report an incident');

if ($result): ?>
  <h1>Report submitted</h1>
  <div class="alert success">Thank you. Your report was saved with status <strong>New</strong>.</div>
  <div class="secret">
    <p>Tracking ID: <strong class="mono"><?= e($result['tracking']) ?></strong></p>
    <p>Private access code: <strong class="mono"><?= e($result['code']) ?></strong></p>
    <p class="warn">Write these down now. The access code is shown <strong>only once</strong>. We store only a hash of it and cannot recover it.</p>
  </div>
  <h2>Safety tips: <?= e(type_label($result['type'])) ?></h2>
  <ul>
    <?php foreach (safety_tips($result['type']) as $tip): ?><li><?= e($tip) ?></li><?php endforeach; ?>
  </ul>
  <p><a href="status.php">Check the status later</a></p>
<?php else: ?>
  <h1>Report a cyber incident</h1>
  <p>Fields marked * are required. Contact details are optional: leave them empty to stay anonymous.</p>
  <?php if (isset($errors['_form'])): ?><div class="alert error"><?= e($errors['_form']) ?></div><?php endif; ?>
  <?php if ($errors || $uploadErrors): ?><div class="alert error">Please correct the errors below.</div><?php endif; ?>

  <form method="post" action="report.php" enctype="multipart/form-data" novalidate>
    <?= csrf_field() ?>
    <label>Incident type *
      <select name="incident_type" required>
        <option value="">Choose...</option>
        <?= options(INCIDENT_TYPES, $data['incident_type'] ?? '', true) ?>
      </select></label>
    <?= field_error($errors, 'incident_type') ?>

    <label>Title *<input type="text" name="title" maxlength="150" required value="<?= e($data['title'] ?? '') ?>"></label>
    <?= field_error($errors, 'title') ?>

    <label>Description *<textarea name="description" rows="6" maxlength="5000" required><?= e($data['description'] ?? '') ?></textarea></label>
    <?= field_error($errors, 'description') ?>

    <div class="row">
      <div><label>Date and time of incident *<input type="datetime-local" name="incident_at" required value="<?= e($data['incident_at'] ?? '') ?>"></label>
      <?= field_error($errors, 'incident_at') ?></div>
      <div><label>Estimated severity *
        <select name="severity" required><option value="">Choose...</option><?= options(SEVERITIES, $data['severity'] ?? '') ?></select></label>
      <?= field_error($errors, 'severity') ?></div>
    </div>

    <label>Affected system or account *<input type="text" name="affected_system" maxlength="200" required value="<?= e($data['affected_system'] ?? '') ?>"></label>
    <?= field_error($errors, 'affected_system') ?>

    <fieldset>
      <legend>Contact details (optional)</legend>
      <div class="row">
        <div><label>Name<input type="text" name="contact_name" maxlength="100" value="<?= e($data['contact_name'] ?? '') ?>"></label><?= field_error($errors, 'contact_name') ?></div>
        <div><label>Email<input type="email" name="contact_email" maxlength="254" value="<?= e($data['contact_email'] ?? '') ?>"></label><?= field_error($errors, 'contact_email') ?></div>
        <div><label>Phone<input type="tel" name="contact_phone" maxlength="20" value="<?= e($data['contact_phone'] ?? '') ?>"></label><?= field_error($errors, 'contact_phone') ?></div>
      </div>
    </fieldset>

    <label>Evidence (optional): up to 3 files, 5 MB each, PNG/JPG/PDF/TXT/LOG
      <input type="file" name="evidence[]" multiple accept=".png,.jpg,.jpeg,.pdf,.txt,.log" data-max-files="3" data-max-size="5242880"></label>
    <?php foreach ($uploadErrors as $ue): ?><div class="field-error"><?= e($ue) ?></div><?php endforeach; ?>
    <div class="field-error" id="file-js-error" hidden></div>

    <button type="submit">Submit report</button>
  </form>
<?php endif;
page_footer();
