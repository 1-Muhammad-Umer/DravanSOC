FROM docker.elastic.co/beats/filebeat:8.11.0
USER root
COPY filebeat.yml /usr/share/filebeat/filebeat.yml
RUN chmod go-w /usr/share/filebeat/filebeat.yml
# Stay as root so Filebeat can read restricted system log files
