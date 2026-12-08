cmake_minimum_required(VERSION 3.20)

project(Kwantara
	    VERSION 0.1.0
	        DESCRIPTION "Post-Quantum Cryptography Research Lab"
		    LANGUAGES C
	    )

	    set(CMAKE_C_STANDARD 11)
	    set(CMAKE_C_STANDARD_REQUIRED ON)

	    find_path(OQS_INCLUDE_DIR
		        NAMES oqs/oqs.h
			    PATHS "$ENV{HOME}/.local/include"
			        REQUIRED
			)

			find_library(OQS_LIBRARY
				    NAMES oqs
				        PATHS "$ENV{HOME}/.local/lib"
					          "$ENV{HOME}/.local/lib64"
						      REQUIRED
					      )

					      find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)

					      add_executable(kwantara_mlkem
						          src/crypto/mlkem_demo.c
						  )

						  target_include_directories(kwantara_mlkem
							      PRIVATE ${OQS_INCLUDE_DIR}
						      )

						      target_link_libraries(kwantara_mlkem
							          PRIVATE
								      ${OQS_LIBRARY}
								          OpenSSL::Crypto
								  )

								  enable_testing()

								  add_test(
									      NAME MLKEM768_Exchange
									          COMMAND kwantara_mlkem
									  )

