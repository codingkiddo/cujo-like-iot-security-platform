package com.example.iotsecurity.api;

import com.example.iotsecurity.fingerprint.DeviceObservation;
import com.example.iotsecurity.ingestion.ObservationIngestionService;
import com.example.iotsecurity.ingestion.ObservationProcessingResult;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/observations")
public class ObservationController {

    private final ObservationIngestionService observationIngestionService;

    public ObservationController(ObservationIngestionService observationIngestionService) {
        this.observationIngestionService = observationIngestionService;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.ACCEPTED)
    public ObservationProcessingResult ingest(@Valid @RequestBody DeviceObservation observation) {
        return observationIngestionService.process(observation);
    }

    @PostMapping("/s3-event")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public String handleS3Event(@RequestBody String eventPayload) {
        return "Received S3 event payload (" + eventPayload.length() + " bytes). Wire this to ingestion as needed.";
    }
}
