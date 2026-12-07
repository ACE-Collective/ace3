import logging
from typing import Optional

from saq.analysis.observable_registry import ObservableRegistry
from saq.analysis.serialize.observable_serializer import KEY_TYPE, KEY_VALUE


class ObservableRegistrySerializer:
    """Handles serialization and deserialization of ObservableRegistry to/from JSON."""
    
    @staticmethod
    def serialize(registry: ObservableRegistry) -> dict:
        """
        Serialize an ObservableRegistry to JSON-compatible format.
        
        Args:
            registry: The ObservableRegistry to serialize
            
        Returns:
            Dict containing serialized observable store (uuid -> observable json)
        """
        serialized_store = {}
        for uuid, observable in registry.store.items():
            serialized_store[uuid] = observable.json

        return serialized_store
    
    @staticmethod
    def deserialize(registry: ObservableRegistry, json_data: dict, root_uuid: Optional[str] = None):
        """
        Deserialize dict loaded from JSON into an existing ObservableRegistry.
        
        Args:
            registry: The existing ObservableRegistry to deserialize into.  This is modified in place.
            json_data: Dict containing serialized observable store (uuid -> observable json)
            root_uuid: The uuid of the root being loaded, for the log.
            
        Returns:
            ObservableRegistry instance with loaded observables
        """
        # local: light services import the analysis tree but must not load the observable classes (tests/saq/test_imports.py)
        from saq.observables.base import DefaultObservable
        from saq.observables.generator import create_observable_from_dict

        registry.clear()
        
        for uuid, observable_json in json_data.items():
            # Create observable from JSON dict
            observable = create_observable_from_dict(observable_json)
            if observable is None:
                # the type rejects the stored value, which a stricter rule added after the root was saved
                # does. dropping it would drop its analysis, tags and detections, and the next save would
                # make that permanent, so it is kept as stored and never analyzed. a DefaultObservable,
                # because a typed class built around a value its setter rejected lacks what the setter parses
                o_type, o_value = observable_json[KEY_TYPE], observable_json[KEY_VALUE]
                logging.warning(
                    f"observable {uuid} type {o_type} value {o_value!r} in root {root_uuid} is not a valid "
                    f"value of its type: loaded as invalid and will not be analyzed",
                    extra={"observable_uuid": uuid, "observable_type": o_type, "observable_value": o_value,
                           "root_uuid": root_uuid})
                observable = DefaultObservable(o_type, o_value)
                observable.invalid = True

            # Set the JSON to restore all properties
            observable.json = observable_json
            # Store in registry
            registry._store[uuid] = observable

        # Resolve relationship targets from UUID strings to Observable objects
        # This must happen after all observables are loaded into the registry
        for observable in registry.store.values():
            for relationship in observable.relationships:
                # If the target is a string UUID, resolve it to an Observable object
                if isinstance(relationship.target, str):
                    target_observable = registry.get_by_id(relationship.target)
                    if target_observable:
                        relationship.target = target_observable
                    else:
                        logging.warning(f"Could not resolve relationship target UUID {relationship.target} for observable {observable.uuid}")
