FROM docker.elastic.co/elasticsearch/elasticsearch:7.9.3

# 
ENV discovery.type=single-node

# IP
ENV network.host=0.0.0.0

# 
ENV ELASTIC_PASSWORD=elastic123

# 
EXPOSE 9200 9300

# elasticelastic123
RUN echo 'elastic:elastic123' > /usr/share/elasticsearch/config/users

# xpack
RUN echo 'xpack.security.enabled: false' >> /usr/share/elasticsearch/config/elasticsearch.yml