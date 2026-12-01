FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --no-deps --only-binary=:all: -r requirements.txt
COPY device.py notifymock.py ./
# the syslog fixtures of the device drivers (compose: additional context "drivers" = ./drivers)
COPY --from=drivers . /drivers
RUN python device.py --selftest
USER nobody
CMD ["python", "-u", "device.py"]
