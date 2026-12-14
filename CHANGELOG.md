# Changelog

## [0.6.0] — 2026-12-14

### Added

* `surface_mapper.services.count_services_by_host`, `ports_by_host` and
  `summarize_services_by_host` helpers for prioritizing hosts by service count.


## [0.5.0] — 2026-12-14

### Added

* `surface_mapper.services.group_services_by_host` groups normalized services by host, including hosts with no open ports.

## [0.4.0] — 2026-12-13

### Added

* `surface_mapper.services.normalize_services` turns mixed, incomplete and
  duplicate service records into one stable, deduplicated list.

## [0.3.0] — 2026-12-13

### Added

* Diff command to compare saved scan reports.
PY