FROM ubuntu:16.04 AS c1
RUN apt-get update && apt-get install -y openssh-client && apt-get clean

FROM ubuntu:18.04 AS c2
RUN apt-get update && apt-get install -y openssh-client && apt-get clean

FROM ubuntu:20.04 AS c3
RUN apt-get update && apt-get install -y openssh-client && apt-get clean

FROM ubuntu:22.04 AS c4
RUN apt-get update && \
    apt-get install -y openssh-client openssh-server && \
    apt-get clean
RUN useradd -m prueba && \
    echo "prueba:prueba" | chpasswd


RUN mkdir /var/run/sshd

RUN echo "root:root" | chpasswd

RUN sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config

EXPOSE 22
CMD ["/usr/sbin/sshd", "-D"]
