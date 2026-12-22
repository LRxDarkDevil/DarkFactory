# Run Exposure Stage 4

From this directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-4 . && docker run --name exposure-stage-4 -e PORT=8080 -p 8080:8080 exposure-stage-4
```

Check that the service is ready with a GET request to http://localhost:8080/health.
Open http://localhost:8080/dashboard and enter the operations token to view the fleet.
State is stored in SQLite inside the container. Restart the same container with
`docker start exposure-stage-4` to keep the state.

To run the unit tests from this directory with Python 3.13 or newer, use
`python -m unittest discover -p 'test_*.py'`.
