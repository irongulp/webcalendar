<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . "/SourceText.php";

/**
 * Regression tests for report.php cross-user access control.
 *
 *   - event_to_text() masked only access 'R' (private); confidential ('C')
 *     events were shown in full, and private events still leaked location/URL
 *     and site extras.
 *   - HTML event descriptions were emitted without sanitize_html() (stored
 *     XSS), and location/url were not escaped.
 *
 * Procedural page -> source-structure assertions (cf. BlobAndApprovalAccessTest).
 *
 * Covers security-audit run-1:
 *   report.php:event_to_text:access-masking-disagreement (medium)
 *   report.php:event_to_text-html-description-unsanitized (medium)
 */
final class ReportAccessMaskingTest extends TestCase
{
  private string $src;
  private ?string $fn;

  protected function setUp(): void
  {
    $this->src = file_get_contents(__DIR__ . '/../report.php');
    $this->fn = SourceText::phpFunction($this->src, 'event_to_text');
  }

  public function test_event_to_text_masks_confidential_and_private(): void
  {
    self::assertNotNull($this->fn);
    self::assertStringContainsString("translate ( 'This event is private.' )", $this->fn);
    self::assertStringContainsString("translate ( 'This event is confidential.' )", $this->fn);
    self::assertStringContainsString('$masked', $this->fn,
      'a single masked decision must cover R and C.');
  }

  public function test_event_to_text_sanitizes_html_and_escapes_fields(): void
  {
    self::assertNotNull($this->fn);
    self::assertStringContainsString('sanitize_html', $this->fn,
      'HTML descriptions must be sanitized (stored XSS).');
    self::assertMatchesRegularExpression(
      '/htmlspecialchars\s*\(\s*\$event->getLocation/',
      $this->fn,
      'the location must be HTML-escaped before template substitution.'
    );
  }
}
