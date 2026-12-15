# Changelog

## [0.8.0] - 2026-12-15

### Added
- `services_with_unknown_service` (and aliases): per-host list of services whose
  service name is unknown, to prioritize follow-up on unidentified ports.

## [0.7.0] - 2026-12-14

### Added
- `services_with_unknown_version` (and aliases): per-host list of services whose
  version/banner is unknown, to prioritize follow-up.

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