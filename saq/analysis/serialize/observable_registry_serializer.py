import logging
from typing import Dict, Any, Optional

from saq.analysis.observable_registry import ObservableRegistry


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
    def deserialize(registry: ObservableRegistry, json_data: dict, root_uuid: Optional[str]=None):
        """
        Deserialize dict loaded from JSON into an existing ObservableRegistry.
        
        Args:
            registry: The existing ObservableRegistry to deserialize into.  This is modified in place.
            json_data: Dict containing serialized observable store (uuid -> observable json)
            root_uuid: The uuid of the root being loaded, for the log
            
        Returns:
            ObservableRegistry instance with loaded observables
        """
        # local: light services import the analysis tree but must not load the observable classes (tests/saq/test_imports.py)
        from saq.observables.generator import create_observable_from_dict, get_observable_class

        registry.clear()
        
        invalid_uuids = []
        for uuid, observable_json in json_data.items():
            # Create observable from JSON dict
            observable = create_observable_from_dict(observable_json)
            if observable is None:
                o_class = get_observable_class(observable_json.get('type'))
                if o_class is not None and o_class.keep_rejected_stored_value:
                    # a None value skips normalize_value; observable.json below restores the stored value as-is
                    observable = o_class(None)
                    logging.warning("kept stored %s observable %s with value %r that its type now rejects in root %s",
                                    observable_json.get('type'), uuid, observable_json.get('value'), root_uuid,
                                    extra={'observable_uuid': uuid, 'root_uuid': root_uuid})

            if observable:
                # Set the JSON to restore all properties
                observable.json = observable_json
                # Store in registry
                registry._store[uuid] = observable
            else:
                logging.warning("invalid observable type {} value {}".format(
                    observable_json.get('type'), observable_json.get('value')))
                invalid_uuids.append(uuid)
        
        # Remove any invalid observables that couldn't be loaded
        for uuid in invalid_uuids:
            if uuid in registry._store:
                del registry._store[uuid]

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
