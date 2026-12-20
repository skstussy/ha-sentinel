"""HA Sentinel aggregate state receiver."""

import logging
from datetime import timedelta
from pathlib import Path
from time import monotonic

from homeassistant.core import callback
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.update_coordinator import (
    CoordinatorEntity,
    DataUpdateCoordinator,
)

DOMAIN = "ha_sentinel"
VERSION = "2.0.1"
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)
PLATFORMS = ["sensor", "binary_sensor"]


async def async_setup(hass, config):
    from homeassistant.components.frontend import add_extra_js_url
    from homeassistant.components.http import StaticPathConfig

    await hass.http.async_register_static_paths(
        [
            StaticPathConfig(
                "/ha-sentinel-assets", str(Path(__file__).parent / "www"), False
            )
        ]
    )
    add_extra_js_url(hass, f"/ha-sentinel-assets/cards.js?v={VERSION}")
    return True


async def async_setup_entry(hass, entry):
    c = DataUpdateCoordinator(
        hass, logging.getLogger(__name__), name=DOMAIN, config_entry=entry
    )
    entry.runtime_data = c
    c.data = {}
    seen = 0.0

    @callback
    def receive(event):
        nonlocal seen
        data = event.data
        values = data.get("values")
        if not isinstance(values, dict) or not isinstance(
            values.get("failed_logins"), int
        ):
            return
        if any(
            not isinstance(x, (bool, int, str)) or len(str(x)) > 100
            for x in values.values()
        ):
            return
        clean = {"values": values}
        for key, fields in (
            ("countries", ("name", "n", "lon", "lat")),
            ("last", ("id", "time", "country", "type", "score")),
        ):
            rows = data.get(key, [])
            if not isinstance(rows, list):
                return
            clean[key] = [
                {
                    f: r[f]
                    for f in fields
                    if isinstance(r.get(f), (int, float, str)) and len(str(r[f])) <= 100
                }
                for r in rows[:10]
                if isinstance(r, dict)
            ]
        seen = monotonic()
        c.async_set_updated_data(clean)
        hass.bus.async_fire("ha_sentinel_version", {"version": VERSION})

    @callback
    def expire(now):
        if c.data and monotonic() - seen > 120:
            c.async_set_updated_data({})

    entry.async_on_unload(hass.bus.async_listen("ha_sentinel_snapshot", receive))
    entry.async_on_unload(
        async_track_time_interval(hass, expire, timedelta(seconds=30))
    )
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass, entry):
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)


class SentinelEntity(CoordinatorEntity):
    _attr_has_entity_name = True

    def __init__(self, coordinator, key):
        super().__init__(coordinator)
        self.key = key
        self._attr_name = key.replace("_", " ").capitalize()
        self._attr_unique_id = f"{DOMAIN}_{key}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, DOMAIN)},
            name="HA Sentinel",
            manufacturer="HA Sentinel",
            model="Local monitor",
        )

    @property
    def available(self):
        return self.key == "monitoring_online" or self.key in self.coordinator.data.get(
            "values", {}
        )

    @property
    def value(self):
        return self.coordinator.data.get("values", {}).get(self.key)
